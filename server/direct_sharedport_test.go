package server

import (
	"context"
	"errors"
	"io"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/stream"
)

// sendDirect dials addr, sends a SHARED_PORT_CONNECT request for each id in
// order and then the raw command DC_NOP, and returns the connection.
func sendDirect(t *testing.T, addr string, ids ...string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ctx := context.Background()
	st := stream.NewStream(conn)
	for _, id := range ids {
		m := message.NewMessageForStream(st)
		for _, put := range []func() error{
			func() error { return m.PutInt32(ctx, int32(commands.SHARED_PORT_CONNECT)) },
			func() error { return m.PutString(ctx, id) },
			func() error { return m.PutString(ctx, "direct test") },
			func() error { return m.PutInt64(ctx, -1) },
			func() error { return m.PutInt32(ctx, 0) },
			func() error { return m.FinishMessage(ctx) },
		} {
			if err := put(); err != nil {
				t.Fatalf("sending SHARED_PORT_CONNECT: %v", err)
			}
		}
	}
	m := message.NewMessageForStream(st)
	if err := m.PutInt(ctx, commands.DC_NOP); err != nil {
		t.Fatal(err)
	}
	if err := m.FinishMessage(ctx); err != nil {
		t.Fatal(err)
	}
	return conn
}

// TestDirectSharedPortConnect sends a server listening on its own port the
// SHARED_PORT_CONNECT request a client sends first for an address with
// ?sock=. With AcceptSharedPortID set and the id accepted, the command after
// it reaches its handler. A refused id, a second request, and a server with
// no AcceptSharedPortID close the connection without running a handler.
func TestDirectSharedPortConnect(t *testing.T) {
	accept := func(id string) bool { return strings.HasPrefix(id, "collector") }
	for _, tc := range []struct {
		name   string
		accept func(string) bool
		ids    []string
		want   bool
	}{
		{"accepted", accept, []string{"collector3"}, true},
		{"no request", accept, nil, true},
		{"refused id", accept, []string{"schedd"}, false},
		{"invalid id", func(string) bool { return true }, []string{"../x"}, false},
		{"second request", accept, []string{"collector3", "collector4"}, false},
		{"not enabled", nil, []string{"collector3"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := New(nil)
			srv.AcceptSharedPortID = tc.accept
			ran := make(chan struct{}, 1)
			srv.HandleRaw(commands.DC_NOP, func(ctx context.Context, c *Conn) error {
				ran <- struct{}{}
				m := message.NewMessageForStream(c.Stream)
				if err := m.PutInt(ctx, 1); err != nil {
					return err
				}
				return m.FinishMessage(ctx)
			})
			addr := strings.Trim(serveTCP(t, srv), "<>")
			conn := sendDirect(t, addr, tc.ids...)
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			reply, err := message.NewMessageFromStream(stream.NewStream(conn)).GetInt(context.Background())
			if tc.want {
				if err != nil || reply != 1 {
					t.Fatalf("reply %d, %v; want the handler's 1", reply, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("got reply %d; want the connection closed", reply)
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !strings.Contains(err.Error(), "reset") {
				t.Fatalf("read: %v; want the server to close the connection", err)
			}
			select {
			case <-ran:
				t.Fatal("handler ran")
			default:
			}
		})
	}
}

// TestCppPingDirectSharedPort runs the installed condor_ping against a cedar
// server on its own port, at an address naming a shared-port id. condor_ping
// sends SHARED_PORT_CONNECT before its command, as any HTCondor client does
// for a ?sock= address; the server accepts the id and answers. Without
// AcceptSharedPortID the ping fails. Skipped when condor_ping is not
// installed.
func TestCppPingDirectSharedPort(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	condorPing, err := exec.LookPath("condor_ping")
	if err != nil {
		t.Skip("condor_ping not installed")
	}
	config := cppToolConfig(t, "SEC_CLIENT_AUTHENTICATION_METHODS = FS")
	ping := func(t *testing.T, srv *Server) (string, error) {
		t.Helper()
		srv.Handle(commands.DC_NOP_READ, func(context.Context, *Conn) error { return nil }, "READ")
		addr := strings.TrimSuffix(serveTCP(t, srv), ">") + "?sock=collector3>"
		stdout, stderr, err := runTool(t, config, condorPing, "-addr", addr, "READ")
		t.Logf("condor_ping -addr %s READ: %v\nstdout:\n%s\nstderr:\n%s", addr, err, stdout, stderr)
		return stdout, err
	}

	t.Run("accepted", func(t *testing.T) {
		srv := newFSServer("READ")
		srv.AcceptSharedPortID = func(id string) bool { return id == "collector3" }
		if out, err := ping(t, srv); err != nil || !strings.Contains(out, "succeeded") {
			t.Errorf("condor_ping: %v; want it to succeed", err)
		}
	})
	t.Run("not enabled", func(t *testing.T) {
		if _, err := ping(t, newFSServer("READ")); err == nil {
			t.Error("condor_ping succeeded against a server without AcceptSharedPortID")
		}
	})
}
