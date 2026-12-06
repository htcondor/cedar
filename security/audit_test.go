package security

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/htcondor/cedar/audit"
)

// cacheAuditLog records what a session cache reports. Its hook calls back
// into the cache, which deadlocks if the cache reports while holding its lock.
type cacheAuditLog struct {
	mu     sync.Mutex
	cache  *SessionCache
	events []audit.Event
}

func (l *cacheAuditLog) hook(_ context.Context, e audit.Event) {
	_ = l.cache.Size()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

func (l *cacheAuditLog) take() []audit.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.events
	l.events = nil
	return out
}

func newAuditedCache() (*SessionCache, *cacheAuditLog) {
	c := NewSessionCache()
	l := &cacheAuditLog{cache: c}
	c.SetAudit(l.hook)
	return c, l
}

// oneEvent fails unless events is exactly one event of type typ and reason.
func oneEvent(t *testing.T, events []audit.Event, typ audit.Type, reason audit.Reason) audit.Event {
	t.Helper()
	if len(events) != 1 || events[0].Type != typ || events[0].Reason != reason {
		t.Fatalf("events %+v, want one %s (%s)", events, typ, reason)
	}
	return events[0]
}

// TestSessionCacheAuditEnded: a session leaving the cache is reported once,
// with why, and without the cache's lock held.
func TestSessionCacheAuditEnded(t *testing.T) {
	c, log := newAuditedCache()
	c.Store(NewSessionEntry("s1", "<10.0.0.1:9618>", nil, nil, time.Now().Add(time.Hour), 0, ""))
	if events := log.take(); len(events) != 0 {
		t.Fatalf("storing reported %+v", events)
	}
	if !c.Invalidate("s1") {
		t.Fatal("Invalidate found nothing")
	}
	e := oneEvent(t, log.take(), audit.SessionEnded, audit.ReasonInvalidated)
	if e.SessionID != "s1" || e.SessionPeer != "<10.0.0.1:9618>" {
		t.Errorf("ended %+v", e)
	}
	if c.Invalidate("s1") || len(log.take()) != 0 {
		t.Error("invalidating a missing session reported something")
	}

	c.Store(NewSessionEntry("s2", "a", nil, nil, time.Now().Add(-time.Second), 0, ""))
	if _, ok := c.LookupNonExpired("s2"); ok {
		t.Fatal("expired session found")
	}
	oneEvent(t, log.take(), audit.SessionEnded, audit.ReasonExpired)

	c.Store(NewSessionEntry("s3", "a", nil, nil, time.Now().Add(-time.Second), 0, ""))
	if n := c.InvalidateExpired(); n != 1 {
		t.Fatalf("InvalidateExpired = %d", n)
	}
	oneEvent(t, log.take(), audit.SessionEnded, audit.ReasonExpired)

	c.Store(NewSessionEntry("s4", "a", nil, nil, time.Now().Add(time.Hour), 0, ""))
	c.Clear()
	oneEvent(t, log.take(), audit.SessionEnded, audit.ReasonCleared)

	c.SetAudit(nil)
	c.Store(NewSessionEntry("s5", "a", nil, nil, time.Now().Add(time.Hour), 0, ""))
	c.Invalidate("s5")
	if events := log.take(); len(events) != 0 {
		t.Errorf("reported %+v with no hook", events)
	}
}

// TestSessionCacheAuditImported: a claim session entering the cache is
// reported once, as imported from a claim, as the authenticated identity it
// carries; importing the same claim again reports nothing.
func TestSessionCacheAuditImported(t *testing.T) {
	c, log := newAuditedCache()
	const addr = "<127.0.0.1:9618>"
	claimID := addr + "#1700000000#3#" +
		`[Encryption="YES";Integrity="YES";CryptoMethods="AES";]` +
		"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	sesid, err := ImportClaimSession(c, claimID, ClaimSessionOptions{PeerAddr: addr})
	if err != nil {
		t.Fatal(err)
	}
	e := oneEvent(t, log.take(), audit.SessionImported, audit.ReasonClaim)
	if e.SessionID != sesid || e.SessionPeer != addr || !e.Authenticated || e.User != ExecuteSideMatchSessionFQU ||
		e.AuthMethod != string(AuthMethodMatch) {
		t.Errorf("imported %+v", e)
	}
	if _, err := ImportClaimSession(c, claimID, ClaimSessionOptions{PeerAddr: addr}); err != nil {
		t.Fatal(err)
	}
	if events := log.take(); len(events) != 0 {
		t.Errorf("re-import reported %+v", events)
	}
	if _, err := ImportFileTransferSession(c, claimID, ClaimSessionOptions{PeerAddr: addr}); err != nil {
		t.Fatal(err)
	}
	oneEvent(t, log.take(), audit.SessionImported, audit.ReasonFileTransfer)
}

// TestAuditReason: an attached reason wins; otherwise a closed connection is
// io, a canceled context is canceled, and the stage decides the rest.
func TestAuditReason(t *testing.T) {
	live := context.Background()
	done, cancel := context.WithCancel(context.Background())
	cancel()
	wrapped := fmt.Errorf("outer: %w", withReason(audit.ReasonSessionNotFound, errors.New("no such session")))
	cases := []struct {
		ctx   context.Context
		err   error
		stage audit.Stage
		want  audit.Reason
	}{
		{live, wrapped, audit.StageResume, audit.ReasonSessionNotFound},
		{live, fmt.Errorf("read: %w", io.EOF), audit.StageAuthenticate, audit.ReasonIO},
		{done, errors.New("anything"), audit.StageAuthenticate, audit.ReasonCanceled},
		{live, errors.New("bad MAC"), audit.StageAuthenticate, audit.ReasonAuthFailed},
		{live, errors.New("bad key"), audit.StageKeyExchange, audit.ReasonKeyExchange},
		{live, errors.New("bad ad"), audit.StageRequest, audit.ReasonProtocol},
	}
	for _, c := range cases {
		if got := auditReason(c.ctx, c.err, c.stage); got != c.want {
			t.Errorf("auditReason(%v, %s) = %s, want %s", c.err, c.stage, got, c.want)
		}
	}
	if wrapped.Error() != "outer: no such session" || !errors.Is(wrapped, wrapped) {
		t.Errorf("withReason changed the message: %q", wrapped.Error())
	}
}

// TestTokenCredential: the claims a token credential reports.
func TestTokenCredential(t *testing.T) {
	c := tokenCredential(map[string]any{
		"iss": "pool.example", "sub": "alice@pool.example", "jti": "abc123",
		"scope": "condor:/READ condor:/WRITE", "exp": float64(1900000000),
	}, "POOL")
	if c.Issuer != "pool.example" || c.Subject != "alice@pool.example" || c.ID != "abc123" || c.KeyID != "POOL" ||
		!slices.Equal(c.Scopes, []string{"condor:/READ", "condor:/WRITE"}) || c.Expires.Unix() != 1900000000 {
		t.Errorf("credential %+v", *c)
	}
	if c := tokenCredential(map[string]any{"sub": 7}, ""); c.Subject != "" || !c.Expires.IsZero() || c.Scopes != nil {
		t.Errorf("malformed claims gave %+v", *c)
	}
}

// TestCertCredential: a certificate credential names the subject, issuer,
// serial and fingerprint.
func TestCertCredential(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4242),
		Subject:      pkix.Name{CommonName: "host.example"},
		NotAfter:     time.Now().Add(time.Hour).Truncate(time.Second),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	c := certCredential(cert)
	if c.CertSubject != "CN=host.example" || c.CertIssuer != "CN=host.example" || c.CertSerial != "4242" ||
		len(c.CertSHA256) != 64 || !c.Expires.Equal(tmpl.NotAfter) {
		t.Errorf("credential %+v", *c)
	}
}

// TestSessionCacheAuditReplaced: a session displaced by another stored under
// its id is reported ended; storing the same session again is not.
func TestSessionCacheAuditReplaced(t *testing.T) {
	c, log := newAuditedCache()
	first := NewSessionEntry("dup", "a", nil, nil, time.Now().Add(time.Hour), 0, "")
	c.Store(first)
	c.Store(first)
	if events := log.take(); len(events) != 0 {
		t.Fatalf("re-storing a session reported %+v", events)
	}
	c.Store(NewSessionEntry("dup", "b", nil, nil, time.Now().Add(time.Hour), 0, ""))
	if e := oneEvent(t, log.take(), audit.SessionEnded, audit.ReasonReplaced); e.SessionPeer != "a" {
		t.Errorf("ended %+v, want the displaced session", e)
	}

	// storeNew takes an id only from an expired session, which it reports so.
	c.Store(NewSessionEntry("old", "a", nil, nil, time.Now().Add(-time.Second), 0, ""))
	_ = log.take()
	if _, stored := c.storeNew(NewSessionEntry("old", "b", nil, nil, time.Now().Add(time.Hour), 0, "")); !stored {
		t.Fatal("storeNew kept an expired session")
	}
	oneEvent(t, log.take(), audit.SessionEnded, audit.ReasonExpired)
}

// TestSessionCacheAuditPendingInherited: sessions inherited before a hook is
// set are reported when it is, once; other imports are not held back.
func TestSessionCacheAuditPendingInherited(t *testing.T) {
	c := NewSessionCache()
	inherited := NewSessionEntry("family", "<parent>", nil, nil, time.Time{}, 0, "")
	c.Store(inherited)
	c.reportImported(audit.ReasonInherited, inherited)
	c.reportImported(audit.ReasonMinted, NewSessionEntry("minted", "<child>", nil, nil, time.Time{}, 0, ""))

	log := &cacheAuditLog{cache: c}
	c.SetAudit(log.hook)
	if e := oneEvent(t, log.take(), audit.SessionImported, audit.ReasonInherited); e.SessionID != "family" {
		t.Errorf("imported %+v", e)
	}
	c.SetAudit(log.hook)
	if events := log.take(); len(events) != 0 {
		t.Errorf("setting the hook again reported %+v", events)
	}
}

// TestSessionCacheAuditMintedClaim: a startd's minted claim session is
// reported imported, as the identity it authenticates.
func TestSessionCacheAuditMintedClaim(t *testing.T) {
	c, log := newAuditedCache()
	mc, err := MintClaimSession(c, MintClaimOptions{Sinful: "<127.0.0.1:9618>", Birthdate: 1700000000, SequenceNum: 8})
	if err != nil {
		t.Fatal(err)
	}
	if e := oneEvent(t, log.take(), audit.SessionImported, audit.ReasonClaimMinted); e.SessionID != mc.SessionID() || !e.Authenticated {
		t.Errorf("imported %+v", e)
	}
}

// TestAuditAttemptNoCredential: a method that completes without the peer
// presenting a credential is not reported as authenticating it.
func TestAuditAttemptNoCredential(t *testing.T) {
	var got []audit.Event
	a := &Authenticator{auditHook: func(_ context.Context, e audit.Event) { got = append(got, e) }}
	a.auditAttempt(context.Background(), AuthSSL, &SecurityNegotiation{User: "unauthenticated@unmapped"}, nil)
	a.auditAttempt(context.Background(), AuthSSL, &SecurityNegotiation{User: "ssl@unmapped"}, nil)
	if len(got) != 2 {
		t.Fatalf("events %+v", got)
	}
	if got[0].Outcome != audit.Failure || got[0].Reason != audit.ReasonNoCredential || got[0].AuthenticatedAs != "" {
		t.Errorf("anonymous attempt %+v", got[0])
	}
	if got[1].Outcome != audit.Success || got[1].AuthenticatedAs != "ssl@unmapped" {
		t.Errorf("certificate attempt %+v", got[1])
	}
}

// TestResetAudit: a second handshake on one Authenticator starts clean.
func TestResetAudit(t *testing.T) {
	a := &Authenticator{config: &SecurityConfig{}}
	a.auditStage, a.auditCommand, a.auditCmdKnown = audit.StagePostAuth, 5, true
	a.resumeID, a.resumedFrom, a.validCommands = "s", "<x>", 3
	a.sessionExpiry, a.sessionLease = time.Now(), time.Minute
	a.resetAudit()
	if a.auditStage != audit.StageRequest || a.auditCmdKnown || a.auditCommand != 0 || a.resumeID != "" ||
		a.resumedFrom != "" || a.validCommands != 0 || !a.sessionExpiry.IsZero() || a.sessionLease != 0 {
		t.Errorf("state after reset: %+v", a)
	}
}
