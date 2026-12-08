package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/htcondor/cedar/audit"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// connEvent is an audit event and what ConnFromContext returned for its
// context.
type connEvent struct {
	audit.Event
	conn net.Conn
	ok   bool
}

// connLog is an audit.Hook that keeps every event with its connection.
type connLog struct {
	mu     sync.Mutex
	events []connEvent
}

func (l *connLog) hook(ctx context.Context, e audit.Event) {
	conn, ok := ConnFromContext(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, connEvent{Event: e, conn: conn, ok: ok})
}

func (l *connLog) take() []connEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.events
	l.events = nil
	return out
}

// onlyConnEvent returns the one event of type typ.
func onlyConnEvent(t *testing.T, events []connEvent, typ audit.Type) connEvent {
	t.Helper()
	var found []connEvent
	var types []audit.Type
	for _, e := range events {
		types = append(types, e.Type)
		if e.Type == typ {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d %s events in %v, want 1", len(found), typ, types)
	}
	return found[0]
}

// authenticateFrame is a DC_AUTHENTICATE command in a frame that does not end
// its message, as a client sends it with the security ad to follow.
func authenticateFrame() []byte {
	frame := make([]byte, stream.NormalHeaderSize+8)
	frame[0] = stream.EndFlagPartial
	binary.BigEndian.PutUint32(frame[1:stream.NormalHeaderSize], 8)
	binary.BigEndian.PutUint64(frame[stream.NormalHeaderSize:], uint64(commands.DC_AUTHENTICATE))
	return frame
}

func plaintextSecurityConfig() *security.SecurityConfig {
	return &security.SecurityConfig{
		Authentication: security.SecurityNever,
		Encryption:     security.SecurityNever,
		Integrity:      security.SecurityNever,
	}
}

// TestAuditOpening: a connection whose command cannot be read is reported at
// StageCommand with a reason for what the peer did and its first bytes.
func TestAuditOpening(t *testing.T) {
	header := []byte{stream.EndFlagComplete, 0, 0, 0, 13}
	tlsHello := []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03}
	for _, tc := range []struct {
		name string
		send []byte
		// hold keeps the connection open after sending, until the handshake
		// deadline closes it.
		hold    bool
		reason  audit.Reason
		opening []byte
	}{
		{"connect and close", nil, false, audit.ReasonNoData, nil},
		{"http", []byte("GET / HTTP/1.1\r\nHost: example\r\n\r\n"), false, audit.ReasonProtocol, []byte("GET / HT")},
		{"tls client hello", tlsHello, false, audit.ReasonProtocol, tlsHello[:8]},
		{"ssh banner", []byte("SSH-2.0-OpenSSH_9.6\r\n"), false, audit.ReasonProtocol, []byte("SSH-2.0-")},
		{"one byte not cedar", []byte("G"), false, audit.ReasonProtocol, []byte("G")},
		{"frame too large", []byte{stream.EndFlagComplete, 0x7f, 0xff, 0xff, 0xff, 0, 0, 0}, false, audit.ReasonProtocol, []byte{1, 0x7f, 0xff, 0xff, 0xff, 0, 0, 0}},
		{"frame without a command", []byte{stream.EndFlagComplete, 0, 0, 0, 2, 0, 0}, false, audit.ReasonProtocol, []byte{1, 0, 0, 0, 2, 0, 0}},
		{"frame header then eof", header, false, audit.ReasonIO, header},
		{"partial frame then eof", append(append([]byte{}, header...), 0, 0, 0, 0, 0), false, audit.ReasonIO, append(append([]byte{}, header...), 0, 0, 0)},
		{"silent until deadline", nil, true, audit.ReasonDeadline, nil},
		{"partial frame until deadline", append(append([]byte{}, header...), 0, 0), true, audit.ReasonDeadline, append(append([]byte{}, header...), 0, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := New(nil)
				srv.HandshakeDeadline = time.Minute
				log := &connLog{}
				srv.Audit = log.hook
				serverConn, clientConn := net.Pipe()
				defer func() { _ = clientConn.Close() }()

				served := make(chan error, 1)
				go func() { served <- srv.ServeConn(context.Background(), serverConn) }()
				wrote := make(chan struct{})
				go func() {
					defer close(wrote)
					if len(tc.send) > 0 {
						// The server may close before reading it all.
						_, _ = clientConn.Write(tc.send)
					}
					if !tc.hold {
						_ = clientConn.Close()
					}
				}()
				err := <-served
				<-wrote
				if err == nil {
					t.Fatal("ServeConn returned nil")
				}
				if got := errors.Is(err, ErrHandshakeDeadline); got != tc.hold {
					t.Errorf("ServeConn = %v; deadline %t, want %t", err, got, tc.hold)
				}

				e := onlyConnEvent(t, log.take(), audit.HandshakeFailed)
				if e.Stage != audit.StageCommand || e.Outcome != audit.Failure || e.Direction != audit.Inbound || e.Err == nil {
					t.Errorf("event %+v", e.Event)
				}
				if e.Reason != tc.reason {
					t.Errorf("Reason = %q, want %q", e.Reason, tc.reason)
				}
				if !bytes.Equal(e.Opening, tc.opening) {
					t.Errorf("Opening = %q, want %q", e.Opening, tc.opening)
				}
				if !e.ok || e.conn != serverConn {
					t.Errorf("ConnFromContext = %v, %t; want the served conn", e.conn, e.ok)
				}
			})
		})
	}
}

// TestAuditOpeningCanceled: the server's context ending takes precedence over
// what the peer sent.
func TestAuditOpeningCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := New(nil)
		log := &connLog{}
		srv.Audit = log.hook
		serverConn, clientConn := net.Pipe()
		defer func() { _ = clientConn.Close() }()
		ctx, cancel := context.WithCancel(context.Background())
		served := make(chan error, 1)
		go func() { served <- srv.ServeConn(ctx, serverConn) }()
		if _, err := clientConn.Write([]byte{stream.EndFlagComplete, 0, 0}); err != nil {
			t.Fatal(err)
		}
		cancel()
		if err := <-served; err == nil {
			t.Error("ServeConn returned nil for a canceled connection")
		}
		e := onlyConnEvent(t, log.take(), audit.HandshakeFailed)
		if e.Reason != audit.ReasonCanceled || !bytes.Equal(e.Opening, []byte{1, 0, 0}) {
			t.Errorf("Reason %q Opening %q, want canceled and the three bytes sent", e.Reason, e.Opening)
		}
	})
}

// TestAuditDeadlineDuringHandshake: a connection that sends its DC_AUTHENTICATE
// command and then stalls in the security handshake is reported by the
// handshake, at its stage, with ReasonDeadline rather than the I/O error the
// close caused, and with the connection in its context. Over a pipe the
// security package sees io.ErrClosedPipe, which it does not class as I/O; over
// TCP it sees a closed-connection error it reports as ReasonIO.
func TestAuditDeadlineDuringHandshake(t *testing.T) {
	check := func(t *testing.T, events []connEvent, serverConn net.Conn, err error) {
		t.Helper()
		if !errors.Is(err, ErrHandshakeDeadline) {
			t.Errorf("ServeConn = %v, want ErrHandshakeDeadline", err)
		}
		e := onlyConnEvent(t, events, audit.HandshakeFailed)
		if e.Stage != audit.StageRequest || e.Reason != audit.ReasonDeadline || len(e.Opening) != 0 {
			t.Errorf("handshake.failed stage %q reason %q opening %q; want request, deadline, none", e.Stage, e.Reason, e.Opening)
		}
		if !e.ok || e.conn != serverConn {
			t.Errorf("ConnFromContext = %v, %t; want the served conn", e.conn, e.ok)
		}
	}
	t.Run("pipe", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			srv := New(plaintextSecurityConfig())
			srv.HandshakeDeadline = time.Minute
			log := &connLog{}
			srv.Audit = log.hook
			serverConn, clientConn := net.Pipe()
			defer func() { _ = clientConn.Close() }()
			served := make(chan error, 1)
			go func() { served <- srv.ServeConn(context.Background(), serverConn) }()
			// The pipe's write returns once the server has read the command.
			if _, err := clientConn.Write(authenticateFrame()); err != nil {
				t.Fatal(err)
			}
			err := <-served
			check(t, log.take(), serverConn, err)
		})
	})
	t.Run("tcp", func(t *testing.T) {
		srv := New(plaintextSecurityConfig())
		srv.HandshakeDeadline = 200 * time.Millisecond
		log := &connLog{}
		srv.Audit = log.hook
		client, server := acceptPair(t)
		served := make(chan error, 1)
		go func() { served <- srv.ServeConn(context.Background(), server) }()
		if _, err := client.Write(authenticateFrame()); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-served:
			check(t, log.take(), server, err)
		case <-time.After(10 * time.Second):
			t.Fatal("ServeConn did not return")
		}
	})
}

// TestConnFromContextFullHandshake: every event of a full handshake, those the
// security handshake reports and those the server does, and the handler's
// context, carry the connection ServeConn was given.
func TestConnFromContextFullHandshake(t *testing.T) {
	ran := make(chan limitsDispatch, 1)
	srv := newClaimToBeServer(ran)
	handlerConn := make(chan net.Conn, 1)
	srv.Handle(readCmd, func(ctx context.Context, _ *Conn) error {
		c, _ := ConnFromContext(ctx)
		handlerConn <- c
		return nil
	}, "READ")
	log := &connLog{}
	srv.Audit = log.hook

	serverConn, clientConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- srv.ServeConn(ctx, serverConn) }()
	st := stream.NewStream(clientConn)
	st.SetPeerAddr(limitsServerAddr)
	if _, err := security.NewAuthenticator(claimToBeClientConfig(readCmd, security.NewSessionCache()), st).ClientHandshake(ctx); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-served; err != nil {
		t.Fatalf("ServeConn = %v", err)
	}
	if c := <-handlerConn; c != serverConn {
		t.Errorf("handler's ConnFromContext = %v, want the served conn", c)
	}
	events := log.take()
	for _, typ := range []audit.Type{audit.AuthAttempt, audit.SessionCreated, audit.AuthzAllowed} {
		onlyConnEvent(t, events, typ)
	}
	for _, e := range events {
		if !e.ok || e.conn != serverConn {
			t.Errorf("%s: ConnFromContext = %v, %t; want the served conn", e.Type, e.conn, e.ok)
		}
		if len(e.Opening) != 0 {
			t.Errorf("%s: Opening = %q, want none", e.Type, e.Opening)
		}
	}
}

// TestConnFromContextRaw: a raw command's handler and its audit event get the
// connection, and the handler reads the stream as it would without a hook.
func TestConnFromContextRaw(t *testing.T) {
	const rawCmd = 60911
	srv := New(nil)
	type seen struct {
		conn    net.Conn
		ok      bool
		payload string
		pending int
	}
	got := make(chan seen, 1)
	srv.HandleRaw(rawCmd, func(ctx context.Context, c *Conn) error {
		conn, ok := ConnFromContext(ctx)
		payload, err := c.Message.GetString(ctx)
		if err != nil {
			return err
		}
		got <- seen{conn, ok, payload, srv.Pending()}
		return nil
	})
	log := &connLog{}
	srv.Audit = log.hook

	serverConn, clientConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- srv.ServeConn(ctx, serverConn) }()
	msg := message.NewMessageForStream(stream.NewStream(clientConn))
	if err := msg.PutInt(ctx, rawCmd); err != nil {
		t.Fatal(err)
	}
	if err := msg.PutString(ctx, "payload past the opening bytes"); err != nil {
		t.Fatal(err)
	}
	if err := msg.FinishMessage(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil {
		t.Fatalf("ServeConn = %v", err)
	}
	s := <-got
	if !s.ok || s.conn != serverConn {
		t.Errorf("handler's ConnFromContext = %v, %t; want the served conn", s.conn, s.ok)
	}
	if s.payload != "payload past the opening bytes" {
		t.Errorf("handler read %q", s.payload)
	}
	if s.pending != 0 {
		t.Errorf("Pending() in the handler = %d, want 0", s.pending)
	}
	if e := onlyConnEvent(t, log.take(), audit.AuthzAllowed); !e.ok || e.conn != serverConn {
		t.Errorf("authz.allowed ConnFromContext = %v, %t; want the served conn", e.conn, e.ok)
	}
}

// TestPending: a connection held in the security handshake is pending, and is
// not once it closes.
func TestPending(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := New(plaintextSecurityConfig())
		srv.HandshakeDeadline = 0
		released := make(chan int, 1)
		srv.AdmitConnection = func(net.Conn) (func(), error) {
			return func() { released <- srv.Pending() }, nil
		}
		if n := srv.Pending(); n != 0 {
			t.Fatalf("Pending() = %d before any connection", n)
		}
		serverConn, clientConn := net.Pipe()
		served := make(chan error, 1)
		go func() { served <- srv.ServeConn(context.Background(), serverConn) }()
		// The pipe's write returns once the server has read the command; it
		// then waits in the handshake for the security ad.
		if _, err := clientConn.Write(authenticateFrame()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if n := srv.Pending(); n != 1 {
			t.Errorf("Pending() = %d mid-handshake, want 1", n)
		}
		_ = clientConn.Close()
		if n := <-released; n != 0 {
			t.Errorf("Pending() = %d when released, want 0", n)
		}
		if err := <-served; err != nil {
			t.Logf("ServeConn: %v", err)
		}
		if n := srv.Pending(); n != 0 {
			t.Errorf("Pending() = %d after, want 0", n)
		}
	})
}
