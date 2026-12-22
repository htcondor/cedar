package server

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// followOnAfter serves one connection whose client authenticates with a
// token signed with the key in keyDir for advertiseStartdCmd, waits for wait,
// then sends readCmd on the same session. The server's session lasts
// duration seconds if that is not zero. It reports whether readCmd ran.
func followOnAfter(t *testing.T, keyDir, token string, duration int, wait time.Duration) bool {
	t.Helper()
	ran := make(chan limitsDispatch, 4)
	srv := newLimitsServer(keyDir, ran)
	srv.SecurityConfig.SessionDuration = duration

	serverConn, clientConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.ServeConn(ctx, serverConn) }()

	st := stream.NewStream(clientConn)
	st.SetPeerAddr(limitsServerAddr)
	cfg := limitsClientConfig(token, advertiseStartdCmd, security.NewSessionCache())
	if _, err := security.NewAuthenticator(cfg, st).ClientHandshake(ctx); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	select {
	case <-ran:
	case <-ctx.Done():
		t.Fatalf("first command did not run: %v", ctx.Err())
	}

	time.Sleep(wait)
	msg := message.NewMessageForStream(st)
	if err := msg.PutInt(ctx, readCmd); err != nil {
		t.Fatalf("send follow-on command: %v", err)
	}
	if err := msg.FinishMessage(ctx); err != nil {
		t.Fatalf("send follow-on command: %v", err)
	}
	// After a follow-on that ran, the server waits for another command.
	time.Sleep(200 * time.Millisecond)
	_ = clientConn.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	case <-ctx.Done():
		t.Fatalf("ServeConn did not return: %v", ctx.Err())
	}
	select {
	case <-ran:
		return true
	default:
		return false
	}
}

// tokenExpiring returns a token signed with the key in keyDir that expires in
// in.
func tokenExpiring(t *testing.T, keyDir string, in time.Duration) string {
	t.Helper()
	now := time.Now()
	tok, err := security.GenerateJWT(keyDir, "POOL", "alice@"+limitsTrustDomain, limitsTrustDomain,
		now.Unix(), now.Add(in).Unix(), []string{"ADVERTISE_STARTD"})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// A session authenticated with a token ends when the token expires, and a
// kept-open connection runs no command once its session has ended.
func TestFollowOnAfterTokenExpires(t *testing.T) {
	keyDir := tokenKeyDir(t)
	if followOnAfter(t, keyDir, tokenExpiring(t, keyDir, 2*time.Second), 0, 2500*time.Millisecond) {
		t.Error("a follow-on command ran after the session's token expired")
	}
}

// The server's session duration ends a kept-open connection's session too.
func TestFollowOnAfterSessionDuration(t *testing.T) {
	keyDir := tokenKeyDir(t)
	if followOnAfter(t, keyDir, tokenExpiring(t, keyDir, time.Hour), 1, 1500*time.Millisecond) {
		t.Error("a follow-on command ran after the session's duration")
	}
}

func TestFollowOnWhileSessionLasts(t *testing.T) {
	keyDir := tokenKeyDir(t)
	if !followOnAfter(t, keyDir, tokenExpiring(t, keyDir, time.Hour), 0, 100*time.Millisecond) {
		t.Error("a follow-on command did not run on a live session")
	}
}
