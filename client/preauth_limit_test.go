package client

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// replyServer accepts one connection, reads the client's opening message and
// answers it with a message of n bytes.
func replyServer(t *testing.T, n int) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		st := stream.NewStream(conn)
		ctx := context.Background()
		if _, err := st.ReceiveCompleteMessage(ctx); err != nil {
			return
		}
		_ = st.SendMessage(ctx, make([]byte, n))
		// Hold the connection until the client is done with it.
		_, _ = st.ReceiveFrame(ctx)
	}()
	return "<" + l.Addr().String() + ">"
}

// The client refuses a handshake message over its pre-handshake limit, by
// default and as configured, and reads it when the limit is turned off.
func TestPreAuthMessageLimit(t *testing.T) {
	const reply = 300 * 1024 // over the default limit, under MaxMessageSize
	cases := []struct {
		name     string
		limit    int
		tooLarge bool
	}{
		{"default", 0, true},
		{"configured below the reply", 100 * 1024, true},
		{"configured above the reply", 400 * 1024, false},
		{"off", -1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, err := ConnectAndAuthenticateWithConfig(ctx, &ClientConfig{
				Address:             replyServer(t, reply),
				PreAuthMessageLimit: tc.limit,
				Security: &security.SecurityConfig{
					AuthMethods:    []security.AuthMethod{security.AuthFS},
					Authentication: security.SecurityRequired,
					Command:        60125,
					SessionCache:   security.NewSessionCache(),
				},
			})
			if err == nil {
				t.Fatal("handshake succeeded against a server that answers with zeros")
			}
			if got := errors.Is(err, stream.ErrMessageTooLarge); got != tc.tooLarge {
				t.Errorf("handshake error %v: ErrMessageTooLarge = %t, want %t", err, got, tc.tooLarge)
			}
		})
	}
}
