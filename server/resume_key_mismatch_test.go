package server

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/htcondor/cedar/audit"
	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

const echoCmd = 81020 // READ; reads one integer and sends it back

// echoRoundTrip serves one connection: the client handshakes with cliCfg,
// sends 42 and reads the answer. It returns the client's negotiation and the
// error of its handshake or exchange.
func echoRoundTrip(t *testing.T, srv *Server, cliCfg *security.SecurityConfig) (*security.SecurityNegotiation, error) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.ServeConn(ctx, serverConn)
	}()
	defer func() { <-done }()

	st := stream.NewStream(clientConn)
	st.SetPeerAddr(limitsServerAddr)
	neg, err := security.NewAuthenticator(cliCfg, st).ClientHandshake(ctx)
	if err != nil {
		return nil, err
	}
	out := message.NewMessageForStream(st)
	if err := out.PutInt(ctx, 42); err != nil {
		return neg, err
	}
	if err := out.FinishMessage(ctx); err != nil {
		return neg, err
	}
	got, err := message.NewMessageFromStream(st).GetInt(ctx)
	if err != nil {
		return neg, err
	}
	if got != 42 {
		t.Fatalf("echo answered %d", got)
	}
	return neg, nil
}

// TestResumeWithMismatchedKey: the server's copy of a session holds a
// different key from the client's. Resuming succeeds, since resumption proves
// nothing about the key, and the client's first message then fails to
// decrypt. The server reports the resumption as failed for a key mismatch;
// the client gets ErrResumedSessionRejected and drops the session, so the
// next connection authenticates afresh and works.
func TestResumeWithMismatchedKey(t *testing.T) {
	srvCache := security.NewSessionCache()
	srv := New(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthClaimToBe},
		Authentication: security.SecurityRequired,
		Encryption:     security.SecurityRequired,
		Integrity:      security.SecurityRequired,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		UIDDomain:      "pool",
		SessionCache:   srvCache,
	})
	srv.Authorizer = func(_, _, user string) bool { return user != UnauthenticatedFQU }
	srv.Handle(echoCmd, func(ctx context.Context, c *Conn) error {
		v, err := message.NewMessageFromStream(c.Stream).GetInt(ctx)
		if err != nil {
			return err
		}
		out := message.NewMessageForStream(c.Stream)
		if err := out.PutInt(ctx, v); err != nil {
			return err
		}
		return out.FinishMessage(ctx)
	}, "READ")
	log := &auditLog{}
	srv.Audit = log.hook
	cliCache := security.NewSessionCache()

	if _, err := echoRoundTrip(t, srv, claimToBeClientConfig(echoCmd, cliCache)); err != nil {
		t.Fatalf("first connection: %v", err)
	}
	created := only(t, log.take(), audit.SessionCreated)

	// Give the server's copy of the session another key.
	for _, e := range srvCache.Snapshot() {
		srvCache.Store(security.NewSessionEntry(e.ID(), e.Addr(),
			&security.KeyInfo{Data: bytes.Repeat([]byte{0x3C}, 32), Protocol: e.KeyInfo().Protocol},
			e.Policy(), e.Expiration(), e.Lease(), e.Tag()))
	}
	_ = log.take()

	neg, err := echoRoundTrip(t, srv, claimToBeClientConfig(echoCmd, cliCache))
	if neg == nil || !neg.SessionResumed {
		t.Fatalf("second connection did not resume (err %v)", err)
	}
	if !errors.Is(err, stream.ErrResumedSessionRejected) {
		t.Fatalf("second connection: %v, want ErrResumedSessionRejected", err)
	}
	if _, ok := cliCache.Lookup(created.SessionID); ok {
		t.Error("the client kept the session the server rejected")
	}
	failed := only(t, log.take(), audit.SessionResumeFailed)
	if failed.Reason != audit.ReasonKeyMismatch || failed.SessionID != created.SessionID ||
		failed.Command != echoCmd || failed.Outcome != audit.Failure {
		t.Errorf("session.resume_failed %+v", failed)
	}

	neg, err = echoRoundTrip(t, srv, claimToBeClientConfig(echoCmd, cliCache))
	if err != nil || neg.SessionResumed {
		t.Fatalf("third connection: resumed=%t err=%v, want a fresh session that works", neg != nil && neg.SessionResumed, err)
	}
}

// TestNamedSessionKeptOnRejection: a session the caller names is the
// caller's to manage, so a rejected connection leaves it cached.
func TestNamedSessionKeptOnRejection(t *testing.T) {
	srvCache := security.NewSessionCache()
	srv := New(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthClaimToBe},
		Authentication: security.SecurityRequired,
		Encryption:     security.SecurityRequired,
		Integrity:      security.SecurityRequired,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		UIDDomain:      "pool",
		SessionCache:   srvCache,
	})
	srv.Authorizer = func(_, _, user string) bool { return user != UnauthenticatedFQU }
	srv.Handle(echoCmd, func(ctx context.Context, c *Conn) error {
		_, err := message.NewMessageFromStream(c.Stream).GetInt(ctx)
		return err
	}, "READ")
	cliCache := security.NewSessionCache()

	neg, err := echoRoundTrip(t, srv, claimToBeClientConfig(echoCmd, cliCache))
	if neg == nil {
		t.Fatalf("first connection: %v", err)
	}
	sid := neg.SessionId
	for _, e := range srvCache.Snapshot() {
		srvCache.Store(security.NewSessionEntry(e.ID(), e.Addr(),
			&security.KeyInfo{Data: bytes.Repeat([]byte{0x3C}, 32), Protocol: e.KeyInfo().Protocol},
			e.Policy(), e.Expiration(), e.Lease(), e.Tag()))
	}

	cfg := claimToBeClientConfig(echoCmd, cliCache)
	cfg.SessionID = sid
	if _, err := echoRoundTrip(t, srv, cfg); err == nil {
		t.Fatal("a connection with the wrong key worked")
	}
	if _, ok := cliCache.Lookup(sid); !ok {
		t.Error("the client dropped a session the caller named")
	}
}
