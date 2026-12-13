package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/audit"
	"github.com/htcondor/cedar/client"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// budgetRecorder is a stream.ReceiveBudget shared by every connection a test
// server serves. It can refuse past a limit, panic on a given reservation,
// and signal each reservation it grants.
type budgetRecorder struct {
	mu        sync.Mutex
	limit     int // refuse a reservation taking held past this; 0 = never
	panicAt   int // panic on this reservation (1-based); 0 = never
	held      int
	peak      int
	reserves  int
	reserved  chan int // if set, receives held after each granted reservation
	connsSeen int
}

func (b *budgetRecorder) forConn(net.Conn) stream.ReceiveBudget {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.connsSeen++
	return b
}

var errBudgetExhausted = errors.New("budget exhausted")

func (b *budgetRecorder) Reserve(n int) error {
	b.mu.Lock()
	b.reserves++
	if b.panicAt > 0 && b.reserves == b.panicAt {
		b.mu.Unlock()
		panic("reserve")
	}
	if b.limit > 0 && b.held+n > b.limit {
		b.mu.Unlock()
		return errBudgetExhausted
	}
	b.held += n
	b.peak = max(b.peak, b.held)
	held := b.held
	b.mu.Unlock()
	if b.reserved != nil {
		b.reserved <- held
	}
	return nil
}

func (b *budgetRecorder) Release(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held -= n
}

func (b *budgetRecorder) state() (held, peak, reserves int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.held, b.peak, b.reserves
}

// writeFrameHeader writes a frame header declaring n body bytes.
func writeFrameHeader(c net.Conn, end byte, n int) error {
	h := make([]byte, stream.NormalHeaderSize)
	h[0] = end
	binary.BigEndian.PutUint32(h[1:], uint32(n))
	_, err := c.Write(h)
	return err
}

// fsServer returns a server authenticating by FS that runs handler for
// authCmd.
func fsServer(handler HandlerFunc) *Server {
	srv := New(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthFS},
		Authentication: security.SecurityRequired,
	})
	srv.Handle(preAuthTestCmd, handler)
	return srv
}

const preAuthTestCmd = 60125 // arbitrary authenticated command

// serveOne serves the server end of a pipe and returns the client end and
// ServeConn's result.
func serveOne(t *testing.T, srv *Server) (net.Conn, <-chan error) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() { _ = clientConn.Close() })
	done := make(chan error, 1)
	go func() { done <- srv.ServeConn(context.Background(), serverConn) }()
	return clientConn, done
}

// A connection whose opening message is over the pending-phase limit is
// closed when its header arrives, before the server buffers any of it, and
// the failure is audited as such.
func TestPreAuthLimitRefusesOversizedOpeningMessage(t *testing.T) {
	srv := fsServer(nil)
	var log auditLog
	srv.Audit = log.hook
	budget := &budgetRecorder{}
	srv.ReceiveBudget = budget.forConn

	c, done := serveOne(t, srv)
	go func() {
		_ = writeFrameHeader(c, stream.EndFlagComplete, stream.DefaultPreAuthMessageLimit+1)
	}()
	err := <-done
	if !errors.Is(err, stream.ErrMessageTooLarge) {
		t.Fatalf("ServeConn = %v, want ErrMessageTooLarge", err)
	}
	e := only(t, log.take(), audit.HandshakeFailed)
	if e.Reason != audit.ReasonMessageTooLarge || e.Stage != audit.StageCommand {
		t.Errorf("audited %s at %s, want %s at %s", e.Reason, e.Stage, audit.ReasonMessageTooLarge, audit.StageCommand)
	}
	if _, peak, _ := budget.state(); peak != 0 {
		t.Errorf("the refused message was buffered: %d bytes", peak)
	}
	if n := srv.Pending(); n != 0 {
		t.Errorf("Pending() = %d after the connection closed, want 0", n)
	}
}

// A security request over the limit, sent as many frames that are each
// small, fails the handshake once the message passes the limit.
func TestPreAuthLimitRefusesOversizedSecurityRequest(t *testing.T) {
	srv := fsServer(nil)
	var log auditLog
	srv.Audit = log.hook

	c, done := serveOne(t, srv)
	go func() {
		ctx := context.Background()
		msg := message.NewMessageForStream(stream.NewStream(c))
		ad := classad.New()
		_ = ad.Set("Padding", strings.Repeat("x", stream.DefaultPreAuthMessageLimit))
		if msg.PutInt(ctx, commands.DC_AUTHENTICATE) != nil || msg.PutClassAd(ctx, ad) != nil {
			return // the server closed the connection part way
		}
		_ = msg.FinishMessage(ctx)
	}()
	err := <-done
	if !errors.Is(err, stream.ErrMessageTooLarge) {
		t.Fatalf("ServeConn = %v, want ErrMessageTooLarge", err)
	}
	e := only(t, log.take(), audit.HandshakeFailed)
	if e.Reason != audit.ReasonMessageTooLarge || e.Stage != audit.StageRequest {
		t.Errorf("audited %s at %s, want %s at %s", e.Reason, e.Stage, audit.ReasonMessageTooLarge, audit.StageRequest)
	}
}

// Once a connection reaches its handler the pending-phase limit and budget
// are off its stream: messages far over the limit go both ways, on the
// server's stream and on the client's, and the budget is neither held nor
// consulted while the handler runs.
func TestPreAuthLimitLiftedAtHandler(t *testing.T) {
	const big = 3 * 1024 * 1024 // several full frames
	budget := &budgetRecorder{}
	type seen struct {
		limit            int
		held, reserves   int
		got              int
		reservesAfterGot int
	}
	ran := make(chan seen, 1)
	srv := fsServer(func(ctx context.Context, c *Conn) error {
		var s seen
		s.limit = c.Stream.MessageLimit()
		s.held, _, s.reserves = budget.state()
		data, err := c.Stream.ReceiveCompleteMessage(ctx)
		if err != nil {
			ran <- s
			return err
		}
		s.got = len(data)
		_, _, s.reservesAfterGot = budget.state()
		ran <- s
		return sendInFrames(ctx, c.Stream, data)
	})
	srv.ReceiveBudget = budget.forConn
	addr := serveTCP(t, srv)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cli, err := client.ConnectAndAuthenticateWithConfig(ctx, &client.ClientConfig{
		Address: addr,
		Security: &security.SecurityConfig{
			AuthMethods:    []security.AuthMethod{security.AuthFS},
			Authentication: security.SecurityRequired,
			Command:        preAuthTestCmd,
			SessionCache:   security.NewSessionCache(),
		},
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = cli.Close() }()
	st := cli.GetStream()
	if st.MessageLimit() != 0 {
		t.Errorf("client stream limit after the handshake = %d, want 0", st.MessageLimit())
	}
	if err := sendInFrames(ctx, st, make([]byte, big)); err != nil {
		t.Fatalf("send: %v", err)
	}
	reply, err := st.ReceiveCompleteMessage(ctx)
	if err != nil {
		t.Fatalf("reply: %v", err)
	}
	if len(reply) != big {
		t.Errorf("reply is %d bytes, want %d", len(reply), big)
	}
	s := <-ran
	if s.limit != 0 {
		t.Errorf("handler's stream limit = %d, want 0", s.limit)
	}
	if s.reserves == 0 {
		t.Error("the budget was never consulted during the handshake")
	}
	if s.held != 0 {
		t.Errorf("the budget held %d when the handler ran, want 0", s.held)
	}
	if s.got != big {
		t.Errorf("handler read %d bytes, want %d", s.got, big)
	}
	if s.reservesAfterGot != s.reserves {
		t.Errorf("the handler's reads reserved from the budget: %d reservations, was %d", s.reservesAfterGot, s.reserves)
	}
}

// sendInFrames sends data as one message of full-size frames.
func sendInFrames(ctx context.Context, st *stream.Stream, data []byte) error {
	const frame = 512 * 1024
	for len(data) > frame {
		if err := st.SendPartialMessage(ctx, data[:frame]); err != nil {
			return err
		}
		data = data[frame:]
	}
	return st.SendMessage(ctx, data)
}

// A peer that sends only a frame header holds a small buffer, not the size
// the header declares, and that is released when the connection ends.
func TestReceiveBudgetHeaderOnlyPeer(t *testing.T) {
	const declared = 200 * 1024 // under the pending-phase limit
	budget := &budgetRecorder{reserved: make(chan int, 16)}
	srv := fsServer(nil)
	srv.ReceiveBudget = budget.forConn

	c, done := serveOne(t, srv)
	if err := writeFrameHeader(c, stream.EndFlagComplete, declared); err != nil {
		t.Fatalf("write frame header: %v", err)
	}
	held := <-budget.reserved
	if held > declared/4 {
		t.Errorf("a header alone made the server hold %d bytes of a %d-byte frame", held, declared)
	}
	_ = c.Close()
	if err := <-done; err == nil {
		t.Fatal("ServeConn succeeded on a truncated frame")
	}
	if held, _, _ := budget.state(); held != 0 {
		t.Errorf("budget holds %d after the connection closed, want 0", held)
	}
}

// The handshake deadline closing a pending connection releases what it held.
func TestReceiveBudgetReleasedAtHandshakeDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		budget := &budgetRecorder{reserved: make(chan int, 16)}
		srv := fsServer(nil)
		srv.ReceiveBudget = budget.forConn
		srv.HandshakeDeadline = time.Minute

		c, done := serveOne(t, srv)
		if err := writeFrameHeader(c, stream.EndFlagComplete, 100*1024); err != nil {
			t.Fatalf("write frame header: %v", err)
		}
		<-budget.reserved
		if err := <-done; !errors.Is(err, ErrHandshakeDeadline) {
			t.Fatalf("ServeConn = %v, want ErrHandshakeDeadline", err)
		}
		if held, _, _ := budget.state(); held != 0 {
			t.Errorf("budget holds %d after the deadline, want 0", held)
		}
	})
}

// A budget that refuses fails the connection: it is closed and audited, and
// nothing stays reserved or pending.
func TestReceiveBudgetRefusalClosesConnection(t *testing.T) {
	budget := &budgetRecorder{limit: 100}
	srv := fsServer(nil)
	var log auditLog
	srv.Audit = log.hook
	srv.ReceiveBudget = budget.forConn

	c, done := serveOne(t, srv)
	go func() {
		ctx := context.Background()
		_, _ = security.NewAuthenticator(&security.SecurityConfig{
			AuthMethods:    []security.AuthMethod{security.AuthFS},
			Authentication: security.SecurityRequired,
			Command:        preAuthTestCmd,
			SessionCache:   security.NewSessionCache(),
		}, stream.NewStream(c)).ClientHandshake(ctx)
	}()
	err := <-done
	if !errors.Is(err, stream.ErrBufferRefused) || !errors.Is(err, errBudgetExhausted) {
		t.Fatalf("ServeConn = %v, want ErrBufferRefused wrapping the budget's error", err)
	}
	e := only(t, log.take(), audit.HandshakeFailed)
	if e.Reason != audit.ReasonBufferRefused {
		t.Errorf("audited %s, want %s", e.Reason, audit.ReasonBufferRefused)
	}
	if held, _, _ := budget.state(); held != 0 {
		t.Errorf("budget holds %d after the refusal, want 0", held)
	}
	if n := srv.Pending(); n != 0 {
		t.Errorf("Pending() = %d after the refusal, want 0", n)
	}
}

// A panic while a connection is pending still releases what it holds.
func TestReceiveBudgetReleasedOnPanic(t *testing.T) {
	budget := &budgetRecorder{panicAt: 2}
	srv := fsServer(nil)
	srv.ReceiveBudget = budget.forConn

	serverConn, c := net.Pipe()
	defer func() { _ = c.Close() }()
	recovered := make(chan any, 1)
	go func() {
		defer func() { recovered <- recover() }()
		_ = srv.ServeConn(context.Background(), serverConn)
	}()
	go func() {
		// A frame larger than the first buffer, so the stream grows it and
		// asks the budget a second time.
		if writeFrameHeader(c, stream.EndFlagComplete, 100*1024) == nil {
			_, _ = c.Write(make([]byte, 100*1024))
		}
	}()
	if r := <-recovered; r == nil {
		t.Fatal("ServeConn returned without the budget's panic")
	}
	if held, _, reserves := budget.state(); held != 0 || reserves != 2 {
		t.Errorf("after the panic the budget holds %d over %d reservations, want 0 over 2", held, reserves)
	}
	if n := srv.Pending(); n != 0 {
		t.Errorf("Pending() = %d after the panic, want 0", n)
	}
}

// A raw command's opening message is the unauthenticated peer's: the rest of
// it, read by the handler, stays under the pre-handshake limit.
func TestRawHandlerKeepsPreAuthLimit(t *testing.T) {
	const rawCmd = 60126
	const frames = 3 // the rest of the opening message, in 1 MiB frames

	srv := New(nil)
	got := make(chan error, 1)
	srv.HandleRaw(rawCmd, func(ctx context.Context, c *Conn) error {
		for {
			_, end, err := c.Stream.ReceiveFrameWithEnd(ctx)
			if err != nil {
				got <- err
				return err
			}
			if end != stream.EndFlagPartial {
				got <- nil
				return nil
			}
		}
	})

	c, done := serveOne(t, srv)
	go func() {
		var cmd [8]byte
		binary.BigEndian.PutUint64(cmd[:], rawCmd)
		if writeFrameHeader(c, stream.EndFlagPartial, len(cmd)) != nil {
			return
		}
		if _, err := c.Write(cmd[:]); err != nil {
			return
		}
		body := bytes.Repeat([]byte{'x'}, stream.MaxMessageSize)
		for i := range frames {
			end := byte(stream.EndFlagPartial)
			if i == frames-1 {
				end = stream.EndFlagComplete
			}
			if writeFrameHeader(c, end, len(body)) != nil {
				return
			}
			if _, err := c.Write(body); err != nil {
				return
			}
		}
	}()
	err := <-got
	if serr := <-done; serr == nil {
		t.Errorf("ServeConn returned nil after the handler's read failed")
	}
	if !errors.Is(err, stream.ErrMessageTooLarge) {
		t.Fatalf("raw handler read of an oversized opening message: err = %v, want ErrMessageTooLarge", err)
	}
}
