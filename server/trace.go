package server

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/htcondor/cedar/rpctrace"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// TracedCommand describes a command the server is dispatching, for
// Server.TraceCommand.
//
// It names the command, the peer and the session, and nothing the command
// carries: an ad can name private attributes and their values, and a span is
// exported to wherever traces go.
type TracedCommand struct {
	// Command is the command being dispatched: the real command for an
	// authenticated one (DC_SEC_QUERY for condor_ping), the integer read for
	// a raw one.
	Command int

	// Peer is the peer's network address.
	Peer string

	// Raw is a command sent without a security handshake. It has no
	// Negotiation and can carry no trace context.
	Raw bool

	// FollowOn is a command sent on a kept-alive connection after the first
	// (see Conn.KeepAlive), and Sequence its place on the connection: 0 for
	// the command the handshake carried, 1 for the first follow-on, and so
	// on. A follow-on is a bare command integer on the established session,
	// so it carries no trace context of its own. Trace is still the one the
	// connection's handshake carried, but it is not put on ctx: it is the
	// context of the command that opened the connection, so record it as a
	// link.
	FollowOn bool
	Sequence int

	// Negotiation is the session the command runs on: whether it was resumed
	// (SessionResumed), the authentication method (NegotiatedAuth), whether
	// it authenticated and is encrypted, the handshake's start and duration,
	// and the peer's identity (User, for a trust decision). nil for a raw
	// command. Read it; do not change it.
	Negotiation *security.SecurityNegotiation

	// Trace is the trace context the peer sent with the handshake; the zero
	// value, which is not IsValid, when it sent none.
	Trace rpctrace.TraceContext

	// Trusted reports whether the server honours Trace as the parent of its
	// span for the command: Trace is valid, and the session authenticated
	// its peer and is encrypted, which with AES-GCM also binds the ad that
	// carried Trace into the session's integrity check. Any other context
	// could have been chosen by the peer, or rewritten on the way, along with
	// its sampling decision; record it as a span link, or ignore it. The
	// hook may apply a stricter rule (an identity, an authorization level)
	// from Negotiation.
	Trusted bool
}

// TraceResult is what a traced command did, passed to the function
// Server.TraceCommand returned. It carries no error text: a handler's error
// can quote what the peer sent.
type TraceResult struct {
	// Class is the outcome: ErrorNone; ErrorDenied for a command the session
	// may not run (refused by the handshake or at dispatch); ErrorCanceled
	// when the connection's context ended; ErrorHandler for a handler that
	// returned an error.
	Class rpctrace.ErrorClass

	// KeptOpen reports that the handler took the connection over (KeepOpen),
	// as a CCB registration or a relayed stream does: the command ended but
	// the connection lives on outside the server.
	KeptOpen bool

	// KeepAlive reports that the handler asked for a follow-on command on the
	// same connection (Conn.KeepAlive).
	KeepAlive bool

	// FinishedEarly reports that the handler ended the command with
	// Conn.FinishTrace before returning, as a handler serving a connection
	// for its whole life (a CCB registration) does. KeptOpen and KeepAlive
	// are then unknown and false, and Class is ErrorNone.
	FinishedEarly bool

	// BytesSent and BytesReceived count the bytes exchanged on the
	// connection while the command ran, from its dispatch to its handler's
	// return. The handshake's bytes are not included.
	BytesSent     uint64
	BytesReceived uint64
}

// traceTrusted reports whether the server takes the trace context neg carries
// as its parent: it must be valid and the session must have authenticated the
// peer.
func traceTrusted(neg *security.SecurityNegotiation) bool {
	return neg.Trace.IsValid() && neg.Authentication && neg.Encryption
}

// refusal marks an error from commandRefusal: the session may not run the
// command. It reads as the error it wraps.
type refusal struct{ err error }

func (r refusal) Error() string { return r.err.Error() }
func (r refusal) Unwrap() error { return r.err }

func isRefusal(err error) bool {
	var r refusal
	return errors.As(err, &r)
}

// serverTrace is one traced command in progress. The zero value, which
// startTrace returns when there is no hook, does nothing. It reports once:
// whichever of done and Conn.FinishTrace comes first.
type serverTrace struct {
	finish     func(TraceResult)
	st         *stream.Stream
	sent, recv uint64
	reported   uint32 // atomic; 1 once reported
}

// outcome is how a command ended, besides its error.
type outcome struct {
	refused   bool
	keptOpen  bool
	keepAlive bool
	early     bool
}

// FinishTrace reports the command to Server.TraceCommand's completion now, as
// having succeeded, rather than when the handler returns. A handler that
// serves its connection for as long as it lives -- a CCB registration can last
// days -- calls it once the request is answered, so the command's span ends
// then. It is safe to call more than once, from any goroutine, and does
// nothing when the command is not traced.
func (c *Conn) FinishTrace() {
	c.trace.done(context.Background(), nil, outcome{early: true})
}

// startTrace calls Server.TraceCommand for cmd, if it is set, and returns the
// handler's context: ctx, with the peer's trace context on it when it is
// trusted and cmd is not a follow-on, and with whatever values the hook added.
func (s *Server) startTrace(ctx context.Context, st *stream.Stream, cmd TracedCommand) (context.Context, serverTrace) {
	h := s.TraceCommand
	if h == nil {
		return ctx, serverTrace{}
	}
	base := ctx
	if cmd.Trusted && !cmd.FollowOn {
		base = rpctrace.ContextWithTraceContext(ctx, cmd.Trace)
	}
	hctx, finish := h(base, cmd)
	// A context that adds values shares ctx's Done channel; one that does not
	// could end the handler on its own, or outlive the connection.
	if hctx == nil || hctx.Done() != ctx.Done() {
		hctx = base
	}
	if finish == nil {
		return hctx, serverTrace{}
	}
	return hctx, serverTrace{finish: finish, st: st, sent: st.BytesSent(), recv: st.BytesReceived()}
}

// traceHandshakeRefusal reports a command the handshake refused, which never
// reached dispatch.
func (s *Server) traceHandshakeRefusal(ctx context.Context, st *stream.Stream, peer string, neg *security.SecurityNegotiation, err error) {
	if !neg.Authentication {
		neg.User = ""
	}
	cmd := 0
	if neg.ClientConfig != nil {
		cmd = neg.ClientConfig.AuthorizedCommand()
	}
	_, tr := s.startTrace(ctx, st, TracedCommand{
		Command: cmd, Peer: peer, Negotiation: neg, Trace: neg.Trace, Trusted: traceTrusted(neg),
	})
	tr.done(ctx, err, outcome{refused: true})
}

// done reports the command's outcome, unless it was already reported. ctx is
// the connection's context.
func (t *serverTrace) done(ctx context.Context, err error, o outcome) {
	if t.finish == nil || !atomic.CompareAndSwapUint32(&t.reported, 0, 1) {
		return
	}
	res := TraceResult{
		KeptOpen:      o.keptOpen,
		KeepAlive:     o.keepAlive,
		FinishedEarly: o.early,
		BytesSent:     t.st.BytesSent() - t.sent,
		BytesReceived: t.st.BytesReceived() - t.recv,
	}
	switch {
	case err == nil:
		res.Class = rpctrace.ErrorNone
	case o.refused:
		res.Class = rpctrace.ErrorDenied
	case ctx.Err() != nil:
		res.Class = rpctrace.ErrorCanceled
	default:
		res.Class = rpctrace.ErrorHandler
	}
	t.finish(res)
}
