package server

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/htcondor/cedar/client"
	"github.com/htcondor/cedar/commands"
	"github.com/htcondor/cedar/message"
	"github.com/htcondor/cedar/rpctrace"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

const traceTestCmd = 60321

var sampledTrace = rpctrace.TraceContext{
	TraceID: [16]byte{0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36},
	SpanID:  [8]byte{0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7},
	Flags:   0x01,
}

// serverSaw is what one traced command showed the server.
type serverSaw struct {
	cmd        TracedCommand
	hookCtx    rpctrace.TraceContext
	hookHasCtx bool
	result     TraceResult
}

// traceRecorder is a Server.TraceCommand that records what it is called with.
// The context it returns adds hookValue; with cancelCtx set it returns a
// cancellable one instead, which the server must refuse.
type traceRecorder struct {
	mu        sync.Mutex
	saw       []*serverSaw
	done      chan struct{}
	cancelCtx bool
}

type hookKey struct{}

const hookValue = "from the trace hook"

func newTraceRecorder() *traceRecorder { return &traceRecorder{done: make(chan struct{}, 16)} }

func (r *traceRecorder) hook(ctx context.Context, cmd TracedCommand) (context.Context, func(TraceResult)) {
	s := &serverSaw{cmd: cmd}
	s.hookCtx, s.hookHasCtx = rpctrace.TraceContextFromContext(ctx)
	r.mu.Lock()
	r.saw = append(r.saw, s)
	r.mu.Unlock()
	var hctx context.Context
	if r.cancelCtx {
		c, cancel := context.WithCancel(context.WithValue(ctx, hookKey{}, hookValue))
		cancel() // a hook-ended context, which would stop the handler
		hctx = c
	} else {
		hctx = context.WithValue(ctx, hookKey{}, hookValue)
	}
	return hctx, func(res TraceResult) {
		r.mu.Lock()
		s.result = res
		r.mu.Unlock()
		r.done <- struct{}{}
	}
}

// next waits for the next traced command to finish and returns it. The
// tests run their commands one at a time, so it is the oldest one started.
func (r *traceRecorder) next(t *testing.T) *serverSaw {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(10 * time.Second):
		t.Fatal("no traced command finished")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.saw[0]
	r.saw = r.saw[1:]
	return s
}

// traceHandlerView is what a handler's context showed it.
type traceHandlerView struct {
	trace     rpctrace.TraceContext
	hookValue string
	live      bool
}

// newTracedServer serves a FS server with a TraceCommand hook and one handler
// for traceTestCmd that echoes an int and records the trace context on its
// ctx. auth is the server's authentication level.
func newTracedServer(t *testing.T, auth security.SecurityLevel, rec *traceRecorder, handlerSaw chan<- traceHandlerView) string {
	t.Helper()
	srv := New(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthFS},
		Authentication: auth,
		CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
		Encryption:     security.SecurityOptional,
		Integrity:      security.SecurityOptional,
		SessionCache:   security.NewSessionCache(),
	})
	srv.TraceCommand = rec.hook
	srv.Handle(traceTestCmd, func(ctx context.Context, c *Conn) error {
		tc, _ := rpctrace.TraceContextFromContext(ctx)
		hv, _ := ctx.Value(hookKey{}).(string)
		handlerSaw <- traceHandlerView{trace: tc, hookValue: hv, live: ctx.Err() == nil}
		in := message.NewMessageFromStream(c.Stream)
		v, err := in.GetInt(ctx)
		if err != nil {
			return err
		}
		out := message.NewMessageForStream(c.Stream)
		if err := out.PutInt(ctx, v+1); err != nil {
			return err
		}
		return out.FinishMessage(ctx)
	})
	return serveTCP(t, srv)
}

// TraceResultClient aliases the client's result type, which shares its name
// with the server's.
type TraceResultClient = client.TraceResult

// TracedCommand on the client side.
type clientTracedCommand = client.TracedCommand

// runTracedCommand runs traceTestCmd against addr through
// client.ConnectAndAuthenticateWithConfig with both client trace hooks set,
// tracing as tc, and returns what the client hook reported.
func runTracedCommand(t *testing.T, addr string, auth security.SecurityLevel, cache *security.SessionCache, tc rpctrace.TraceContext) TraceResultClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	results := make(chan TraceResultClient, 2) // room for a wrong second report, so it fails rather than blocks
	cfg := &client.ClientConfig{
		Address: addr,
		Security: &security.SecurityConfig{
			AuthMethods:    []security.AuthMethod{security.AuthFS},
			Authentication: auth,
			CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
			Encryption:     security.SecurityOptional,
			Integrity:      security.SecurityOptional,
			Command:        traceTestCmd,
			SessionCache:   cache,
			TraceContext:   rpctrace.TraceContextFromContext,
		},
		TraceCommand: func(ctx context.Context, cmd clientTracedCommand) (context.Context, func(TraceResultClient)) {
			if cmd.Command != traceTestCmd || cmd.Address != addr {
				t.Errorf("client hook saw %+v", cmd)
			}
			return rpctrace.ContextWithTraceContext(ctx, tc), func(r TraceResultClient) { results <- r }
		},
	}
	cl, err := client.ConnectAndAuthenticateWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	out := message.NewMessageForStream(cl.GetStream())
	if err := out.PutInt(ctx, 41); err != nil {
		t.Fatal(err)
	}
	if err := out.FinishMessage(ctx); err != nil {
		t.Fatal(err)
	}
	in := message.NewMessageFromStream(cl.GetStream())
	if v, err := in.GetInt(ctx); err != nil || v != 42 {
		t.Fatalf("reply %d, %v; want 42", v, err)
	}
	select {
	case r := <-results:
		t.Fatalf("client hook reported before Close: %+v", r)
	default:
	}
	_ = cl.Close()
	_ = cl.Close()
	select {
	case r := <-results:
		select {
		case r2 := <-results:
			t.Fatalf("client hook reported twice: %+v", r2)
		default:
		}
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("client hook did not report on Close")
	}
	return TraceResultClient{}
}

// TestTraceContextRoundTrip sends a sampled trace context from a cedar client
// to a cedar server over a full handshake and then a resumed session. The
// server hook sees it, trusts it (the peer authenticated), and puts it on the
// hook's and the handler's contexts; both hooks get the per-command facts.
func TestTraceContextRoundTrip(t *testing.T) {
	rec := newTraceRecorder()
	handlerSaw := make(chan traceHandlerView, 4)
	addr := newTracedServer(t, security.SecurityRequired, rec, handlerSaw)
	cache := security.NewSessionCache()

	for _, tt := range []struct {
		name    string
		resumed bool
	}{{"full handshake", false}, {"resumed", true}} {
		t.Run(tt.name, func(t *testing.T) {
			tc := sampledTrace
			tc.SpanID[7] ^= byte(len(tt.name)) // a different span per command
			cres := runTracedCommand(t, addr, security.SecurityRequired, cache, tc)
			s := rec.next(t)

			if got := <-handlerSaw; got.trace != tc || got.hookValue != hookValue {
				t.Errorf("handler ctx trace = %x, hook value %q; want %x and the hook's value", got.trace, got.hookValue, tc)
			}
			if s.cmd.Trace != tc || !s.cmd.Trusted {
				t.Errorf("server hook trace = %x trusted=%v, want %x trusted", s.cmd.Trace, s.cmd.Trusted, tc)
			}
			if !s.hookHasCtx || s.hookCtx != tc {
				t.Errorf("server hook ctx trace = %x (%v), want %x", s.hookCtx, s.hookHasCtx, tc)
			}
			neg := s.cmd.Negotiation
			if s.cmd.Command != traceTestCmd || s.cmd.Raw || s.cmd.FollowOn || neg == nil {
				t.Fatalf("server hook command = %+v", s.cmd)
			}
			if neg.SessionResumed != tt.resumed || neg.NegotiatedAuth != security.AuthFS && !tt.resumed || neg.HandshakeDuration <= 0 || neg.HandshakeStart.IsZero() {
				t.Errorf("server negotiation resumed=%v auth=%s handshake=%v, want resumed=%v", neg.SessionResumed, neg.NegotiatedAuth, neg.HandshakeDuration, tt.resumed)
			}
			if s.result.Class != rpctrace.ErrorNone || s.result.BytesSent == 0 || s.result.BytesReceived == 0 {
				t.Errorf("server result = %+v, want ok with bytes both ways", s.result)
			}

			if cres.Class != rpctrace.ErrorNone || cres.Err != nil {
				t.Errorf("client result class=%s err=%v", cres.Class, cres.Err)
			}
			if cres.Negotiation == nil || cres.Negotiation.Trace != tc || cres.Negotiation.SessionResumed != tt.resumed || cres.Negotiation.HandshakeDuration <= 0 {
				t.Errorf("client negotiation = %+v, want trace %x resumed=%v", cres.Negotiation, tc, tt.resumed)
			}
			if cres.Dial.Route != client.RouteDirect || cres.Dial.Address == "" || cres.Dial.Duration <= 0 || cres.Dial.Attempts != 1 {
				t.Errorf("client dial = %+v", cres.Dial)
			}
			if cres.BytesSent <= s.result.BytesReceived || cres.BytesReceived <= s.result.BytesSent {
				t.Errorf("client bytes %d/%d should exceed the handler's %d/%d (they include the handshake)",
					cres.BytesSent, cres.BytesReceived, s.result.BytesReceived, s.result.BytesSent)
			}
		})
	}
}

// TestUntracedCommandCallsHook: a command that carries no trace context, as
// every C++ daemon's does, still reaches the server hook, with no trace and
// nothing on the contexts.
func TestUntracedCommandCallsHook(t *testing.T) {
	rec := newTraceRecorder()
	handlerSaw := make(chan traceHandlerView, 4)
	addr := newTracedServer(t, security.SecurityRequired, rec, handlerSaw)
	runTracedCommand(t, addr, security.SecurityRequired, security.NewSessionCache(), rpctrace.TraceContext{})
	s := rec.next(t)
	if s.cmd.Trace.IsValid() || s.cmd.Trusted || s.hookHasCtx {
		t.Errorf("server hook saw trace %x trusted=%v ctx=%v for an untraced command", s.cmd.Trace, s.cmd.Trusted, s.hookHasCtx)
	}
	if got := <-handlerSaw; got.trace.IsValid() {
		t.Errorf("handler ctx carries %x", got.trace)
	}
}

// TestUnauthenticatedTraceIsUntrusted: a peer that did not authenticate can
// send a trace context, and the hook sees it, but marked untrusted and kept
// off the hook's and the handler's contexts.
func TestUnauthenticatedTraceIsUntrusted(t *testing.T) {
	rec := newTraceRecorder()
	handlerSaw := make(chan traceHandlerView, 4)
	addr := newTracedServer(t, security.SecurityOptional, rec, handlerSaw)
	runTracedCommand(t, addr, security.SecurityNever, security.NewSessionCache(), sampledTrace)
	s := rec.next(t)
	if s.cmd.Negotiation == nil || s.cmd.Negotiation.Authentication {
		t.Fatalf("session authenticated; the test needs one that did not")
	}
	if s.cmd.Trace != sampledTrace {
		t.Errorf("server hook trace = %x, want the peer's %x reported", s.cmd.Trace, sampledTrace)
	}
	if s.cmd.Trusted || s.hookHasCtx {
		t.Errorf("unauthenticated trace trusted=%v on hook ctx=%v; want neither", s.cmd.Trusted, s.hookHasCtx)
	}
	if got := <-handlerSaw; got.trace.IsValid() {
		t.Errorf("handler ctx carries the unauthenticated peer's trace %x", got.trace)
	}
}

// TestRawCommandTraced: a raw command reaches the hook with Raw set and no
// trace context.
func TestRawCommandTraced(t *testing.T) {
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rec := newTraceRecorder()
	srv := New(nil)
	srv.TraceCommand = rec.hook
	srv.HandleRaw(traceTestCmd, func(ctx context.Context, c *Conn) error {
		_, err := c.Message.GetInt(ctx)
		return err
	})
	go func() {
		m := message.NewMessageForStream(stream.NewStream(c1))
		_ = m.PutInt(ctx, traceTestCmd)
		_ = m.PutInt(ctx, 7)
		_ = m.FinishMessage(ctx)
	}()
	if err := srv.ServeConn(ctx, c2); err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
	s := rec.next(t)
	if !s.cmd.Raw || s.cmd.Command != traceTestCmd || s.cmd.Negotiation != nil || s.cmd.Trace.IsValid() || s.result.Class != rpctrace.ErrorNone {
		t.Errorf("raw command traced as %+v, result %+v", s.cmd, s.result)
	}
}

// TestFollowOnRefusalTracedAsDenied: a follow-on command on a kept-alive
// connection is traced with FollowOn and the connection's trace context, and
// one the session may not run is reported as ErrorDenied.
func TestFollowOnRefusalTracedAsDenied(t *testing.T) {
	rec := newTraceRecorder()
	srv := newFSServer("READ")
	srv.SecurityConfig.SessionCache = security.NewSessionCache()
	srv.TraceCommand = rec.hook
	srv.Handle(commands.DC_NOP_READ, func(_ context.Context, c *Conn) error { c.KeepAlive(); return nil }, "READ")
	srv.Handle(commands.DC_NOP_WRITE, func(context.Context, *Conn) error { return nil }, "WRITE")
	addr := serveTCP(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl, err := client.ConnectAndAuthenticateWithConfig(rpctrace.ContextWithTraceContext(ctx, sampledTrace), &client.ClientConfig{
		Address: addr,
		Security: &security.SecurityConfig{
			AuthMethods:    []security.AuthMethod{security.AuthFS},
			Authentication: security.SecurityRequired,
			CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
			Command:        commands.DC_NOP_READ,
			SessionCache:   security.NewSessionCache(),
			TraceContext:   rpctrace.TraceContextFromContext,
		},
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = cl.Close() }()
	if s := rec.next(t); s.result.Class != rpctrace.ErrorNone || s.cmd.FollowOn || s.cmd.Trace != sampledTrace || !s.hookHasCtx || !s.result.KeepAlive {
		t.Fatalf("READ traced as %+v, result %+v", s.cmd, s.result)
	}
	m := message.NewMessageForStream(cl.GetStream())
	if err := m.PutInt(ctx, commands.DC_NOP_WRITE); err != nil {
		t.Fatal(err)
	}
	if err := m.FinishMessage(ctx); err != nil {
		t.Fatal(err)
	}
	s := rec.next(t)
	if s.cmd.Command != commands.DC_NOP_WRITE || !s.cmd.FollowOn || s.cmd.Trace != sampledTrace || !s.cmd.Trusted {
		t.Errorf("follow-on traced as %+v", s.cmd)
	}
	if s.result.Class != rpctrace.ErrorDenied {
		t.Errorf("follow-on result %+v, want denied", s.result)
	}
	if s.hookHasCtx || s.cmd.Sequence != 1 {
		t.Errorf("follow-on: hook ctx carries the connection's trace (%v), sequence %d; want no trace on ctx, sequence 1", s.hookHasCtx, s.cmd.Sequence)
	}
}

// captureClientAd runs a client handshake under cfg against a peer that reads
// the opening DC_AUTHENTICATE message and returns its ad's TraceParent.
func captureClientAd(t *testing.T, ctx context.Context, cfg *security.SecurityConfig) (string, bool) {
	t.Helper()
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	go func() {
		_, _ = security.NewAuthenticator(cfg, stream.NewStream(c1)).ClientHandshake(ctx)
	}()
	defer func() { _ = c2.Close() }()
	m := message.NewMessageFromStream(stream.NewStream(c2))
	if cmd, err := m.GetInt(ctx); err != nil || cmd != commands.DC_AUTHENTICATE {
		t.Fatalf("read command %d: %v", cmd, err)
	}
	ad, err := m.GetClassAd(ctx)
	if err != nil {
		t.Fatalf("read ad: %v", err)
	}
	return ad.EvaluateAttrString("TraceParent")
}

// TestOnlySampledValidTraceIsSent: the client puts TraceParent in the opening
// ad only for a valid, sampled trace context.
func TestOnlySampledValidTraceIsSent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	unsampled := sampledTrace
	unsampled.Flags = 0
	noSpan := sampledTrace
	noSpan.SpanID = [8]byte{}
	for _, tt := range []struct {
		name string
		tc   rpctrace.TraceContext
		ok   bool
		want bool
	}{
		{"sampled", sampledTrace, true, true},
		{"unsampled", unsampled, true, false},
		{"zero span id", noSpan, true, false},
		{"not ok", sampledTrace, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &security.SecurityConfig{
				AuthMethods:    []security.AuthMethod{security.AuthFS},
				Authentication: security.SecurityRequired,
				Command:        traceTestCmd,
				SessionCache:   security.NewSessionCache(),
				TraceContext: func(context.Context) (rpctrace.TraceContext, bool) {
					return tt.tc, tt.ok
				},
			}
			v, sent := captureClientAd(t, ctx, cfg)
			if sent != tt.want {
				t.Fatalf("TraceParent sent=%v (%q), want %v", sent, v, tt.want)
			}
			if sent && v != sampledTrace.TraceParent() {
				t.Errorf("TraceParent = %q, want %q", v, sampledTrace.TraceParent())
			}
		})
	}
	t.Run("no hook", func(t *testing.T) {
		cfg := &security.SecurityConfig{
			AuthMethods: []security.AuthMethod{security.AuthFS}, Authentication: security.SecurityRequired,
			Command: traceTestCmd, SessionCache: security.NewSessionCache(),
		}
		if v, sent := captureClientAd(t, rpctrace.ContextWithTraceContext(ctx, sampledTrace), cfg); sent {
			t.Errorf("TraceParent %q sent with no TraceContext hook", v)
		}
	})
}

// TestNoHookAddsNoAllocations: with no hook the trace sites cost nothing.
func TestNoHookAddsNoAllocations(t *testing.T) {
	srv := New(nil)
	st := stream.NewStream(nil)
	ctx := context.Background()
	neg := &security.SecurityNegotiation{}
	if n := testing.AllocsPerRun(1000, func() {
		_, tr := srv.startTrace(ctx, st, TracedCommand{Command: traceTestCmd, Peer: "x", Negotiation: neg, Trace: sampledTrace, Trusted: true})
		tr.done(ctx, nil, outcome{})
	}); n != 0 {
		t.Errorf("startTrace+done with no hook: %v allocs, want 0", n)
	}
}

// TestHookCannotEndHandlerContext: a hook that returns a context with its own
// cancellation is ignored, and the handler runs on the server's context, with
// the trusted trace still on it.
func TestHookCannotEndHandlerContext(t *testing.T) {
	rec := newTraceRecorder()
	rec.cancelCtx = true
	handlerSaw := make(chan traceHandlerView, 4)
	addr := newTracedServer(t, security.SecurityRequired, rec, handlerSaw)
	runTracedCommand(t, addr, security.SecurityRequired, security.NewSessionCache(), sampledTrace)
	rec.next(t)
	got := <-handlerSaw
	if !got.live || got.hookValue != "" || got.trace != sampledTrace {
		t.Errorf("handler ctx live=%v hook value %q trace %x; want the server's live context with the trace", got.live, got.hookValue, got.trace)
	}
}

// TestHandshakeRefusalTraced: a command a full handshake refuses reaches the
// hook as ErrorDenied, with the trace context the handshake carried.
func TestHandshakeRefusalTraced(t *testing.T) {
	rec := newTraceRecorder()
	srv := newFSServer("READ")
	srv.SecurityConfig.SessionCache = security.NewSessionCache()
	srv.TraceCommand = rec.hook
	srv.Handle(commands.DC_NOP_WRITE, func(context.Context, *Conn) error {
		t.Error("refused handler ran")
		return nil
	}, "WRITE")
	addr := serveTCP(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := client.ConnectAndAuthenticateWithConfig(rpctrace.ContextWithTraceContext(ctx, sampledTrace), &client.ClientConfig{
		Address: addr,
		Security: &security.SecurityConfig{
			AuthMethods:    []security.AuthMethod{security.AuthFS},
			Authentication: security.SecurityRequired,
			CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
			Command:        commands.DC_NOP_WRITE,
			SessionCache:   security.NewSessionCache(),
			TraceContext:   rpctrace.TraceContextFromContext,
		},
	})
	if err == nil {
		t.Fatal("WRITE was not refused")
	}
	s := rec.next(t)
	if s.cmd.Command != commands.DC_NOP_WRITE || s.cmd.Trace != sampledTrace || !s.cmd.Trusted || s.result.Class != rpctrace.ErrorDenied {
		t.Errorf("refusal traced as %+v, result %+v", s.cmd, s.result)
	}
}

// TestUnencryptedTraceIsUntrusted: an authenticated peer on a session without
// encryption sent its trace context in an ad nothing protected, so the server
// reports it but does not take it as its parent.
func TestUnencryptedTraceIsUntrusted(t *testing.T) {
	rec := newTraceRecorder()
	srv := New(&security.SecurityConfig{
		AuthMethods:    []security.AuthMethod{security.AuthFS},
		Authentication: security.SecurityRequired,
		Encryption:     security.SecurityNever,
		Integrity:      security.SecurityNever,
		SessionCache:   security.NewSessionCache(),
	})
	srv.TraceCommand = rec.hook
	sawTrace := make(chan bool, 1)
	srv.Handle(traceTestCmd, func(ctx context.Context, _ *Conn) error {
		_, ok := rpctrace.TraceContextFromContext(ctx)
		sawTrace <- ok
		return nil
	})
	addr := serveTCP(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl, err := client.ConnectAndAuthenticateWithConfig(rpctrace.ContextWithTraceContext(ctx, sampledTrace), &client.ClientConfig{
		Address: addr,
		Security: &security.SecurityConfig{
			AuthMethods:    []security.AuthMethod{security.AuthFS},
			Authentication: security.SecurityRequired,
			Encryption:     security.SecurityNever,
			Integrity:      security.SecurityNever,
			Command:        traceTestCmd,
			SessionCache:   security.NewSessionCache(),
			TraceContext:   rpctrace.TraceContextFromContext,
		},
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = cl.Close() }()
	s := rec.next(t)
	if neg := s.cmd.Negotiation; neg == nil || !neg.Authentication || neg.Encryption {
		t.Fatalf("session %+v; the test needs one authenticated and unencrypted", neg)
	}
	if s.cmd.Trace != sampledTrace || s.cmd.Trusted || s.hookHasCtx || <-sawTrace {
		t.Errorf("unencrypted session: trace %x trusted=%v hook ctx=%v; want reported, untrusted, off ctx", s.cmd.Trace, s.cmd.Trusted, s.hookHasCtx)
	}
}

// TestFinishTraceEndsCommandEarly: a handler that calls FinishTrace reports
// the command then, once, however often it calls it.
func TestFinishTraceEndsCommandEarly(t *testing.T) {
	rec := newTraceRecorder()
	srv := newFSServer()
	srv.SecurityConfig.SessionCache = security.NewSessionCache()
	srv.TraceCommand = rec.hook
	reported := make(chan bool, 1)
	srv.Handle(traceTestCmd, func(context.Context, *Conn) error { return nil })
	srv.Handle(commands.DC_NOP_READ, func(_ context.Context, c *Conn) error {
		c.FinishTrace()
		select {
		case <-rec.done:
			reported <- true
		case <-time.After(5 * time.Second):
			reported <- false
		}
		c.FinishTrace()
		return errors.New("handler failed after finishing its trace")
	}, "READ")
	addr := serveTCP(t, srv)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl, err := client.ConnectAndAuthenticateWithConfig(ctx, &client.ClientConfig{
		Address: addr,
		Security: &security.SecurityConfig{
			AuthMethods:    []security.AuthMethod{security.AuthFS},
			Authentication: security.SecurityRequired,
			CryptoMethods:  []security.CryptoMethod{security.CryptoAES},
			Command:        commands.DC_NOP_READ,
			SessionCache:   security.NewSessionCache(),
		},
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = cl.Close() }()
	if !<-reported {
		t.Fatal("FinishTrace did not report the command")
	}
	rec.mu.Lock()
	s := rec.saw[0]
	rec.mu.Unlock()
	if !s.result.FinishedEarly || s.result.Class != rpctrace.ErrorNone {
		t.Errorf("result %+v, want finished early and ok", s.result)
	}
	select {
	case <-rec.done:
		t.Error("command reported again when its handler returned")
	case <-time.After(200 * time.Millisecond):
	}
}
