package server

import (
	"context"
	"errors"
	"net"

	"github.com/htcondor/cedar/audit"
	"github.com/htcondor/cedar/security"
	"github.com/htcondor/cedar/stream"
)

// reasoned attaches an audit reason to why a session may not run a command.
// It reads, and unwraps, as the error it carries.
type reasoned struct {
	reason audit.Reason
	err    error
}

func (r *reasoned) Error() string { return r.err.Error() }
func (r *reasoned) Unwrap() error { return r.err }

// refusalReason is the audit reason for a commandRefusal error.
func refusalReason(err error) audit.Reason {
	var r *reasoned
	if errors.As(err, &r) {
		return r.reason
	}
	if errors.Is(err, security.ErrCommandNotFound) {
		return audit.ReasonCommandNotFound
	}
	return audit.ReasonLevelNotGranted
}

// auditHook is the hook the server reports to: Audit, else
// SecurityConfig.Audit.
func (s *Server) auditHook() audit.Hook {
	if s.Audit != nil {
		return s.Audit
	}
	if s.SecurityConfig != nil {
		return s.SecurityConfig.Audit
	}
	return nil
}

// auditCommand reports an event about command cmd from peer on session neg
// (nil for a raw command). It does nothing, and costs nothing, without a hook.
func (s *Server) auditCommand(ctx context.Context, typ audit.Type, outcome audit.Outcome, reason audit.Reason, peer string, cmd int, neg *security.SecurityNegotiation, err error) {
	h := s.auditHook()
	if h == nil {
		return
	}
	e := audit.Event{
		Type:      typ,
		Outcome:   outcome,
		Reason:    reason,
		Direction: audit.Inbound,
		Err:       err,
		Peer:      peer,
		Command:   cmd,
		Levels:    s.CommandPerms(cmd),
		User:      UnauthenticatedFQU,
	}
	if neg != nil {
		e.SessionID = neg.SessionId
		e.AuthMethod = string(neg.NegotiatedAuth)
		e.CryptoMethod = string(neg.NegotiatedCrypto)
		e.Authenticated = neg.Authentication
		e.Encrypted = neg.Encryption
		e.AuthenticatedAs = neg.AuthenticatedUser
		e.User = authorizationUser(neg.User, neg.Authentication)
		e.Limits = neg.AuthorizationLimits
		e.Credential = neg.Credential
	}
	audit.Emit(ctx, h, e)
}

// auditRefused reports a command the session may not run.
func (s *Server) auditRefused(ctx context.Context, peer string, cmd int, neg *security.SecurityNegotiation, err error) {
	s.auditCommand(ctx, audit.AuthzDenied, audit.Denied, refusalReason(err), peer, cmd, neg, err)
}

// auditAllowed reports a command about to be dispatched.
func (s *Server) auditAllowed(ctx context.Context, peer string, cmd int, neg *security.SecurityNegotiation) {
	s.auditCommand(ctx, audit.AuthzAllowed, audit.Success, "", peer, cmd, neg, nil)
}

// auditHandlerResult reports a handler that returned an error. ctx is the
// connection's context; st, if not nil, the connection's stream.
//
// A peer's first encrypted message that does not decrypt is not the
// handler's failure: the peer holds a different key. On a resumed session
// that is the resumption failing, since resuming proves nothing about the
// key, and it is reported as such.
func (s *Server) auditHandlerResult(ctx context.Context, st *stream.Stream, peer string, cmd int, neg *security.SecurityNegotiation, err error) {
	if err == nil || err == errKeepOpen {
		return
	}
	typ, reason := audit.CommandFailed, audit.ReasonHandler
	switch {
	case ctx.Err() != nil:
		reason = audit.ReasonCanceled
	case st != nil && st.FirstFrameUndecryptable():
		reason = audit.ReasonKeyMismatch
		if neg != nil && neg.SessionResumed {
			typ = audit.SessionResumeFailed
		}
	}
	s.auditCommand(ctx, typ, audit.Failure, reason, peer, cmd, neg, err)
}

// auditCommandUnread reports a connection whose opening command integer could
// not be read.
func (s *Server) auditCommandUnread(ctx context.Context, conn net.Conn, err error) {
	h := s.auditHook()
	if h == nil {
		return
	}
	reason := audit.ReasonIO
	if ctx.Err() != nil {
		reason = audit.ReasonCanceled
	}
	audit.Emit(ctx, h, audit.Event{
		Type:      audit.HandshakeFailed,
		Outcome:   audit.Failure,
		Reason:    reason,
		Stage:     audit.StageCommand,
		Direction: audit.Inbound,
		Peer:      conn.RemoteAddr().String(),
		Err:       err,
	})
}
