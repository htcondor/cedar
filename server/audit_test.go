package server

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/htcondor/cedar/audit"
	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// auditLog is an audit.Hook that keeps every event.
type auditLog struct {
	mu     sync.Mutex
	events []audit.Event
}

func (l *auditLog) hook(_ context.Context, e audit.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

// types returns the types of the events so far, in order, and forgets them.
func (l *auditLog) take() []audit.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.events
	l.events = nil
	return out
}

func eventTypes(events []audit.Event) []audit.Type {
	out := make([]audit.Type, len(events))
	for i, e := range events {
		out[i] = e.Type
	}
	return out
}

// only returns the one event of type typ, failing unless there is exactly one.
func only(t *testing.T, events []audit.Event, typ audit.Type) audit.Event {
	t.Helper()
	var found []audit.Event
	for _, e := range events {
		if e.Type == typ {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d %s events in %v, want 1", len(found), typ, eventTypes(events))
	}
	return found[0]
}

// TestAuditFullHandshake: a command run after a full handshake reports the
// authentication attempt, the session it created and the authorization, in
// that order, all naming the mapped user and the same session.
func TestAuditFullHandshake(t *testing.T) {
	user := uniqueUser(t)
	ran := make(chan limitsDispatch, 1)
	srv := newClaimToBeServer(ran)
	srv.FQUMapper = func(string, string) string { return user }
	log := &auditLog{}
	srv.Audit = log.hook

	res := dispatchLimits(t, srv, ran, claimToBeClientConfig(readCmd, security.NewSessionCache()), 0)[0]
	if res.serveErr != nil || !res.ran {
		t.Fatalf("ran=%t err=%v", res.ran, res.serveErr)
	}
	events := log.take()
	want := []audit.Type{audit.AuthAttempt, audit.SessionCreated, audit.AuthzAllowed}
	if got := eventTypes(events); !slices.Equal(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	attempt, created, allowed := events[0], events[1], events[2]
	if attempt.Outcome != audit.Success || attempt.AuthMethod != string(security.AuthClaimToBe) {
		t.Errorf("attempt %+v, want a successful CLAIMTOBE", attempt)
	}
	if !created.Authenticated || !created.Encrypted || created.User != user || created.SessionID == "" ||
		created.AuthenticatedAs == "" || created.AuthenticatedAs == user ||
		created.ValidCommands == 0 || created.Expires.Before(time.Now()) || created.Lease == 0 {
		t.Errorf("session.created %+v", created)
	}
	if allowed.Command != readCmd || !slices.Equal(allowed.Levels, []string{"READ"}) ||
		allowed.User != user || allowed.SessionID != created.SessionID {
		t.Errorf("authz.allowed %+v", allowed)
	}
	for _, e := range events {
		if e.Direction != audit.Inbound || e.Peer == "" || e.Time.IsZero() {
			t.Errorf("%s: direction %q peer %q time %v", e.Type, e.Direction, e.Peer, e.Time)
		}
	}
}

// TestAuditSecurityConfigHook: with only SecurityConfig.Audit set, the
// server reports its own events there too.
func TestAuditSecurityConfigHook(t *testing.T) {
	user := uniqueUser(t)
	ran := make(chan limitsDispatch, 1)
	srv := newClaimToBeServer(ran)
	srv.FQUMapper = func(string, string) string { return user }
	srv.Authorizer = func(perm, _, u string) bool { return u == user && perm == "READ" }
	log := &auditLog{}
	cfg := *srv.SecurityConfig
	cfg.Audit = log.hook
	srv.SecurityConfig = &cfg

	_ = dispatchLimits(t, srv, ran, claimToBeClientConfig(readCmd, security.NewSessionCache()), 0)
	want := []audit.Type{audit.AuthAttempt, audit.SessionCreated, audit.AuthzAllowed}
	if got := eventTypes(log.take()); !slices.Equal(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	_ = dispatchLimits(t, srv, ran, claimToBeClientConfig(adminCmd, security.NewSessionCache()), 0)
	only(t, log.take(), audit.AuthzDenied)
}

// TestAuditRefusedCommand: a command the Authorizer refuses on the handshake
// is reported once, as denied for the level it was not granted, and no session
// is reported created.
func TestAuditRefusedCommand(t *testing.T) {
	user := uniqueUser(t)
	ran := make(chan limitsDispatch, 1)
	srv := newClaimToBeServer(ran)
	srv.FQUMapper = func(string, string) string { return user }
	srv.Authorizer = func(perm, _, u string) bool { return u == user && perm == "READ" }
	log := &auditLog{}
	srv.Audit = log.hook

	_ = dispatchLimits(t, srv, ran, claimToBeClientConfig(adminCmd, security.NewSessionCache()), 0)
	events := log.take()
	want := []audit.Type{audit.AuthAttempt, audit.AuthzDenied}
	if got := eventTypes(events); !slices.Equal(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	denied := events[1]
	if denied.Outcome != audit.Denied || denied.Reason != audit.ReasonLevelNotGranted ||
		denied.Command != adminCmd || denied.User != user || denied.Err == nil {
		t.Errorf("authz.denied %+v", denied)
	}
}

// TestAuditUnregisteredCommand: a command with no handler is denied as not
// found.
func TestAuditUnregisteredCommand(t *testing.T) {
	ran := make(chan limitsDispatch, 1)
	srv := newClaimToBeServer(ran)
	log := &auditLog{}
	srv.Audit = log.hook

	_ = dispatchLimits(t, srv, ran, claimToBeClientConfig(unregisteredCmd, security.NewSessionCache()), 0)
	denied := only(t, log.take(), audit.AuthzDenied)
	if denied.Reason != audit.ReasonCommandNotFound || denied.Command != unregisteredCmd {
		t.Errorf("authz.denied %+v", denied)
	}
}

// TestAuditFollowOnRefusal: a follow-on command outside the session's
// authorization is denied at dispatch, after the first command was allowed.
func TestAuditFollowOnRefusal(t *testing.T) {
	user := uniqueUser(t)
	ran := make(chan limitsDispatch, 2)
	srv := newClaimToBeServer(ran)
	srv.FQUMapper = func(string, string) string { return user }
	srv.Authorizer = func(perm, _, u string) bool { return u == user && perm != "ADMINISTRATOR" }
	log := &auditLog{}
	srv.Audit = log.hook

	_ = dispatchLimits(t, srv, ran, claimToBeClientConfig(advertiseStartdCmd, security.NewSessionCache()), adminCmd)
	events := log.take()
	want := []audit.Type{audit.AuthAttempt, audit.SessionCreated, audit.AuthzAllowed, audit.AuthzDenied}
	if got := eventTypes(events); !slices.Equal(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	// CLAIMTOBE bounds the session to the first command's level, so the
	// refusal is the bounding set's, before the Authorizer is asked.
	if d := events[3]; d.Command != adminCmd || d.Reason != audit.ReasonOutsideLimits {
		t.Errorf("authz.denied %+v", d)
	}
}

// TestAuditResumedSession: resuming a session reports the resumption, with
// the address the session was created with, and then the authorization.
func TestAuditResumedSession(t *testing.T) {
	user := uniqueUser(t)
	ran := make(chan limitsDispatch, 1)
	srv := newClaimToBeServer(ran)
	srv.FQUMapper = func(string, string) string { return user }
	log := &auditLog{}
	srv.Audit = log.hook
	cache := security.NewSessionCache()

	_ = dispatchLimits(t, srv, ran, claimToBeClientConfig(readCmd, cache), 0)
	created := only(t, log.take(), audit.SessionCreated)

	res := dispatchLimits(t, srv, ran, claimToBeClientConfig(readCmd, cache), 0)[0]
	if res.serveErr != nil || !res.ran || !res.client.SessionResumed {
		t.Fatalf("second command: ran=%t resumed=%t err=%v", res.ran, res.client != nil && res.client.SessionResumed, res.serveErr)
	}
	events := log.take()
	want := []audit.Type{audit.SessionResumed, audit.AuthzAllowed}
	if got := eventTypes(events); !slices.Equal(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	resumed := events[0]
	if resumed.SessionID != created.SessionID || resumed.SessionPeer == "" || resumed.User != user || !resumed.Authenticated {
		t.Errorf("session.resumed %+v (created %s)", resumed, created.SessionID)
	}
}

// TestAuditResumeUnknownSession: resuming a session the server does not have
// is reported as a failed resumption, not as a failed handshake.
func TestAuditResumeUnknownSession(t *testing.T) {
	const serverAddr = "<127.0.0.1:9618>"
	claimID := serverAddr + "#1700000000#9#" +
		`[Encryption="YES";Integrity="YES";CryptoMethods="AES";]` +
		"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	clientCache := security.NewSessionCache()
	sesid, err := security.ImportClaimSession(clientCache, claimID, security.ClaimSessionOptions{PeerAddr: serverAddr})
	if err != nil {
		t.Fatal(err)
	}

	authz := &globAuthorizer{allow: adminAnyone}
	ran := make(chan handlerView, 1)
	srv := newAdminServer(&security.SecurityConfig{
		Authentication: security.SecurityOptional,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		Encryption:     security.SecurityOptional,
		SessionCache:   security.NewSessionCache(),
	}, authz, ran)
	log := &auditLog{}
	srv.Audit = log.hook

	_ = serve(t, srv, authz, ran, func(ctx context.Context, conn net.Conn) error {
		st := stream.NewStream(conn)
		st.SetPeerAddr(serverAddr)
		_, err := security.NewAuthenticator(&security.SecurityConfig{
			Command: adminCmd, PeerName: serverAddr, SessionCache: clientCache, SessionID: sesid,
		}, st).ClientHandshake(ctx)
		return err
	})
	failed := only(t, log.take(), audit.SessionResumeFailed)
	if failed.Reason != audit.ReasonSessionNotFound || failed.Stage != audit.StageResume || failed.Outcome != audit.Failure ||
		failed.SessionID != sesid || failed.Command != adminCmd {
		t.Errorf("session.resume_failed %+v", failed)
	}
}

// TestAuditNegotiationFailure: a client that refuses authentication the
// server requires fails negotiation, reported with the stage and reason.
func TestAuditNegotiationFailure(t *testing.T) {
	ran := make(chan limitsDispatch, 1)
	srv := newClaimToBeServer(ran)
	log := &auditLog{}
	srv.Audit = log.hook

	cfg := claimToBeClientConfig(readCmd, security.NewSessionCache())
	cfg.Authentication = security.SecurityNever
	_ = dispatchLimits(t, srv, ran, cfg, 0)
	failed := only(t, log.take(), audit.HandshakeFailed)
	if failed.Stage != audit.StageNegotiate || failed.Reason != audit.ReasonAuthPolicyMismatch || failed.Command != readCmd {
		t.Errorf("handshake.failed %+v", failed)
	}
}

// TestAuditTokenCredential: a token-authenticated session reports the token's
// issuer, subject, key and scopes, and the bounding set it imposes.
func TestAuditTokenCredential(t *testing.T) {
	keyDir := tokenKeyDir(t)
	ran := make(chan limitsDispatch, 1)
	srv := newLimitsServer(keyDir, ran)
	log := &auditLog{}
	srv.Audit = log.hook

	token := idToken(t, keyDir, []string{"READ"})
	res := dispatchLimits(t, srv, ran, limitsClientConfig(token, readCmd, security.NewSessionCache()), 0)[0]
	if res.serveErr != nil || !res.ran {
		t.Fatalf("ran=%t err=%v", res.ran, res.serveErr)
	}
	created := only(t, log.take(), audit.SessionCreated)
	c := created.Credential
	if c == nil {
		t.Fatal("session.created carries no credential")
	}
	if c.Issuer != limitsTrustDomain || c.Subject != "alice@"+limitsTrustDomain || c.KeyID != "POOL" ||
		!slices.Contains(c.Scopes, "condor:/READ") || c.Expires.IsZero() {
		t.Errorf("credential %+v", *c)
	}
	if !slices.Contains(created.Limits, "READ") {
		t.Errorf("limits %v, want READ", created.Limits)
	}
}

// TestAuditBadToken: a token the server cannot verify is a failed attempt,
// and the handshake then fails when the client has no other method, without
// reporting the unverified token as a credential.
func TestAuditBadToken(t *testing.T) {
	ran := make(chan limitsDispatch, 1)
	srv := newLimitsServer(tokenKeyDir(t), ran)
	log := &auditLog{}
	srv.Audit = log.hook

	// Signed with a different key than the server's.
	otherDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(otherDir, "POOL"), []byte("a-different-pool-signing-key-32b"), 0o600); err != nil {
		t.Fatal(err)
	}
	token := idToken(t, otherDir, nil)
	res := dispatchLimits(t, srv, ran, limitsClientConfig(token, readCmd, security.NewSessionCache()), 0)[0]
	if res.ran {
		t.Fatal("command ran with a forged token")
	}
	events := log.take()
	want := []audit.Type{audit.AuthAttempt, audit.HandshakeFailed}
	if got := eventTypes(events); !slices.Equal(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	attempt, failed := events[0], events[1]
	if attempt.Outcome != audit.Failure || attempt.Reason != audit.ReasonAuthFailed ||
		attempt.AuthMethod != string(security.AuthToken) || attempt.Credential != nil || attempt.Err == nil {
		t.Errorf("auth.attempt %+v", attempt)
	}
	if failed.Stage != audit.StageAuthenticate || failed.Reason != audit.ReasonClientGaveUp || failed.Command != readCmd {
		t.Errorf("handshake.failed %+v", failed)
	}
}

// TestAuditRawCommand: a raw command is reported allowed, its handler's
// failure as a failed command, and an unknown raw command as not found.
func TestAuditRawCommand(t *testing.T) {
	const okCmd, failCmd, unknownCmd = 60901, 60902, 60903
	srv := New(nil)
	srv.HandleRaw(okCmd, func(context.Context, *Conn) error { return nil })
	srv.HandleRaw(failCmd, func(context.Context, *Conn) error { return errors.New("handler broke") })
	log := &auditLog{}
	srv.Audit = log.hook

	send := func(cmd int) error {
		t.Helper()
		serverConn, clientConn := net.Pipe()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- srv.ServeConn(ctx, serverConn) }()
		msg := message.NewMessageForStream(stream.NewStream(clientConn))
		if err := msg.PutInt(ctx, cmd); err != nil {
			t.Fatal(err)
		}
		if err := msg.FinishMessage(ctx); err != nil {
			t.Fatal(err)
		}
		err := <-done
		_ = clientConn.Close()
		return err
	}

	if err := send(okCmd); err != nil {
		t.Fatalf("raw command: %v", err)
	}
	if a := only(t, log.take(), audit.AuthzAllowed); a.Command != okCmd || a.User != UnauthenticatedFQU || a.Authenticated {
		t.Errorf("raw authz.allowed %+v", a)
	}
	if err := send(failCmd); err == nil {
		t.Fatal("failing handler: ServeConn returned nil")
	}
	events := log.take()
	if f := only(t, events, audit.CommandFailed); f.Command != failCmd || f.Reason != audit.ReasonHandler || f.Err == nil {
		t.Errorf("command.failed %+v", f)
	}
	if err := send(unknownCmd); err == nil {
		t.Fatal("unknown raw command: ServeConn returned nil")
	}
	if d := only(t, log.take(), audit.AuthzDenied); d.Reason != audit.ReasonCommandNotFound || d.Command != unknownCmd {
		t.Errorf("raw authz.denied %+v", d)
	}
}

// TestAuditUnreadCommand: a connection closed before it sends a command is
// reported as a handshake that failed reading it, with nothing sent.
func TestAuditUnreadCommand(t *testing.T) {
	srv := New(nil)
	log := &auditLog{}
	srv.Audit = log.hook
	serverConn, clientConn := net.Pipe()
	_ = clientConn.Close()
	_ = srv.ServeConn(context.Background(), serverConn)
	failed := only(t, log.take(), audit.HandshakeFailed)
	if failed.Stage != audit.StageCommand || failed.Reason != audit.ReasonNoData || len(failed.Opening) != 0 {
		t.Errorf("handshake.failed %+v", failed)
	}
}

// TestAuditOffByDefault: without a hook nothing is reported and nothing
// changes.
func TestAuditOffByDefault(t *testing.T) {
	ran := make(chan limitsDispatch, 1)
	srv := newClaimToBeServer(ran)
	if srv.Audit != nil {
		t.Fatal("Audit set by default")
	}
	res := dispatchLimits(t, srv, ran, claimToBeClientConfig(readCmd, security.NewSessionCache()), 0)[0]
	if res.serveErr != nil || !res.ran {
		t.Fatalf("ran=%t err=%v", res.ran, res.serveErr)
	}
}
