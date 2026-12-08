package security

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/stream"
)

// A server that answers a resumption with a return code other than
// AUTHORIZED or SID_NOT_FOUND refused it. The session leaves the cache, so
// the retry on a new connection authenticates afresh instead of resuming the
// same session and failing the same way.
func TestResumeUnexpectedReturnCodeDropsSession(t *testing.T) {
	const serverAddr = "<127.0.0.1:9618>"
	const command = 60011
	cache := NewSessionCache()
	entry := NewSessionEntry("refused-session", serverAddr,
		&KeyInfo{Data: bytes.Repeat([]byte{0x42}, 32), Protocol: string(CryptoAES)},
		classad.New(), time.Now().Add(time.Hour), time.Hour, "")
	entry.negotiated = true
	cache.Store(entry)
	cache.MapCommand("", serverAddr, "60011", entry.ID())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	serverConn, clientConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	defer func() { _ = clientConn.Close() }()
	go func() {
		ss := stream.NewStream(serverConn)
		in := message.NewMessageFromStream(ss)
		if _, err := in.GetInt(ctx); err != nil {
			return
		}
		if _, err := in.GetClassAd(ctx); err != nil {
			return
		}
		resp := classad.New()
		_ = resp.Set("ReturnCode", "DENIED")
		out := message.NewMessageForStream(ss)
		if out.PutClassAd(ctx, resp) == nil {
			_ = out.FinishMessage(ctx)
		}
	}()

	st := stream.NewStream(clientConn)
	st.SetPeerAddr(serverAddr)
	_, err := NewAuthenticator(&SecurityConfig{Command: command, SessionCache: cache}, st).ClientHandshake(ctx)
	if !IsSessionResumptionError(err) {
		t.Fatalf("ClientHandshake: %v, want a SessionResumptionError", err)
	}
	if _, ok := cache.Lookup(entry.ID()); ok {
		t.Error("the refused session is still cached")
	}
}
