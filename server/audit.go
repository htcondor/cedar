package server

import (
	"context"
	"encoding/binary"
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
// not be read. opening, if not nil, recorded what the peer sent.
func (s *Server) auditCommandUnread(ctx context.Context, conn net.Conn, pc *pendingConn, opening *openingConn, err error) {
	h := s.auditHook()
	if h == nil {
		return
	}
	var reason audit.Reason
	switch {
	case ctx.Err() != nil:
		reason = audit.ReasonCanceled
	case pc.expired.Load():
		reason = audit.ReasonDeadline
	case opening == nil:
		reason = audit.ReasonIO
	default:
		reason = opening.reason()
		// A peer that opens with what reads as a CEDAR frame, but one over
		// the pending-phase limit or one the receive budget refused, is
		// reported as that rather than as not speaking CEDAR.
		if cedarFrameStart(opening.opening()) {
			switch {
			case errors.Is(err, stream.ErrMessageTooLarge):
				reason = audit.ReasonMessageTooLarge
			case errors.Is(err, stream.ErrBufferRefused):
				reason = audit.ReasonBufferRefused
			}
		}
	}
	e := audit.Event{
		Type:      audit.HandshakeFailed,
		Outcome:   audit.Failure,
		Reason:    reason,
		Stage:     audit.StageCommand,
		Direction: audit.Inbound,
		Peer:      conn.RemoteAddr().String(),
		Err:       err,
	}
	if opening != nil {
		e.Opening = opening.opening()
	}
	audit.Emit(ctx, h, e)
}

// openingLen is how many of a peer's first bytes openingConn records.
const openingLen = 8

// openingConn is the connection a stream reads the opening command through
// when the server has an audit hook. It records the first openingLen bytes
// the peer sends and the first error reading failed with, so a connection
// whose command cannot be read can be reported for what the peer did: closed
// at once, sent something that is not CEDAR, or sent a frame and stopped.
//
// The stream asks for exactly as many bytes as it needs (a five-byte frame
// header first), so for the record to hold the peer's first openingLen bytes
// rather than the first five, a read for fewer than are still to record reads
// into the record instead and hands the stream its share. The rest is handed
// out on the following reads, before conn is read again.
//
// It is used from the connection's goroutine alone.
type openingConn struct {
	net.Conn
	head [openingLen]byte
	n    int   // bytes of head recorded
	off  int   // bytes of head handed to the reader
	err  error // the first error reading conn returned
}

func (c *openingConn) Read(p []byte) (int, error) {
	if c.off < c.n {
		k := copy(p, c.head[c.off:c.n])
		c.off += k
		if c.off < c.n {
			return k, nil
		}
		return k, c.err
	}
	if room := len(c.head) - c.n; room > 0 && len(p) < room {
		k, err := c.Conn.Read(c.head[c.n:])
		c.n += k
		c.noteErr(err)
		m := copy(p, c.head[c.off:c.n])
		c.off += m
		if c.off < c.n {
			// Keep the error for the read that hands out the last byte.
			return m, nil
		}
		return m, err
	}
	k, err := c.Conn.Read(p)
	c.noteErr(err)
	if c.n < len(c.head) {
		m := copy(c.head[c.n:], p[:k])
		c.n += m
		c.off += m
	}
	return k, err
}

func (c *openingConn) noteErr(err error) {
	if err != nil && c.err == nil {
		c.err = err
	}
}

// drained reports whether everything read from conn has been handed out.
func (c *openingConn) drained() bool { return c.off == c.n }

// opening returns a copy of the bytes recorded.
func (c *openingConn) opening() []byte {
	if c.n == 0 {
		return nil
	}
	return append([]byte(nil), c.head[:c.n]...)
}

// reason classifies a failure to read the opening command, other than the
// context ending or the handshake deadline: nothing was sent; what was sent
// does not open a CEDAR frame; reading failed part way; or the bytes read
// were framed but did not hold a command (the stream or message layer
// rejected them without a read failing).
func (c *openingConn) reason() audit.Reason {
	head := c.head[:c.n]
	switch {
	case len(head) == 0:
		return audit.ReasonNoData
	case !cedarFrameStart(head):
		return audit.ReasonProtocol
	case c.err != nil:
		return audit.ReasonIO
	default:
		return audit.ReasonProtocol
	}
}

// cedarFrameStart reports whether b, a connection's first bytes, could begin
// a CEDAR frame: [1 byte end flag][4 bytes big-endian length]. A client's
// first frame ends its message or does not (end flag 1 or 0), and its length
// is at most stream.MaxMessageSize, which the stream enforces. An HTTP
// request, a TLS record (0x16) or an SSH banner fails on the first byte.
func cedarFrameStart(b []byte) bool {
	if len(b) == 0 || b[0] > stream.EndFlagComplete {
		return false
	}
	if len(b) >= stream.NormalHeaderSize {
		return binary.BigEndian.Uint32(b[1:stream.NormalHeaderSize]) <= stream.MaxMessageSize
	}
	return true
}
