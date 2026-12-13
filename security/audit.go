package security

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/htcondor/cedar/audit"
	"github.com/htcondor/cedar/stream"
)

// reasonError gives an error an audit reason. It reads, and unwraps, as the
// error it carries, so wrapping one changes no message and no errors.Is.
type reasonError struct {
	reason audit.Reason
	err    error
}

func (e *reasonError) Error() string { return e.err.Error() }
func (e *reasonError) Unwrap() error { return e.err }

// withReason attaches reason to err for the audit trail.
func withReason(reason audit.Reason, err error) error {
	return &reasonError{reason: reason, err: err}
}

// auditReason classifies err, from a handshake that reached stage: the reason
// attached with withReason, else what the error and stage imply.
func auditReason(ctx context.Context, err error, stage audit.Stage) audit.Reason {
	// A limit the stream enforced is the cause whatever the stage made of it.
	if r, ok := streamLimitReason(err); ok {
		return r
	}
	var re *reasonError
	if errors.As(err, &re) {
		return re.reason
	}
	if ctx.Err() != nil {
		return audit.ReasonCanceled
	}
	if isIOError(err) {
		return audit.ReasonIO
	}
	switch stage {
	case audit.StageAuthenticate:
		return audit.ReasonAuthFailed
	case audit.StageKeyExchange:
		return audit.ReasonKeyExchange
	}
	return audit.ReasonProtocol
}

// streamLimitReason returns the reason for err if it is the stream refusing a
// message over its limit or a buffer its receive budget refused.
func streamLimitReason(err error) (audit.Reason, bool) {
	switch {
	case errors.Is(err, stream.ErrMessageTooLarge):
		return audit.ReasonMessageTooLarge, true
	case errors.Is(err, stream.ErrBufferRefused):
		return audit.ReasonBufferRefused, true
	}
	return "", false
}

// isIOError reports whether err is the connection failing rather than the
// peer saying something wrong.
func isIOError(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, ErrNetwork) {
		return true
	}
	var op *net.OpError
	return errors.As(err, &op)
}

// resetAudit starts a server handshake's audit state afresh, so an
// Authenticator used for more than one handshake reports each on its own.
func (a *Authenticator) resetAudit() {
	a.auditHook = a.config.Audit
	a.auditStage = audit.StageRequest
	a.auditCommand, a.auditCmdKnown = 0, false
	a.resumeID, a.resumedFrom = "", ""
	a.sessionExpiry, a.sessionLease = time.Time{}, 0
	a.validCommands = 0
}

// emit sends e to the handshake's hook, filling in what every server event
// shares.
func (a *Authenticator) emit(ctx context.Context, e audit.Event) {
	if a.auditHook == nil {
		return
	}
	e.Direction = audit.Inbound
	if e.Peer == "" && a.stream != nil {
		e.Peer = a.stream.GetPeerAddr()
	}
	audit.Emit(ctx, a.auditHook, e)
}

// sessionEvent fills e's session fields from neg.
func sessionEvent(e *audit.Event, neg *SecurityNegotiation) {
	if neg == nil {
		return
	}
	e.SessionID = neg.SessionId
	e.AuthMethod = string(neg.NegotiatedAuth)
	e.CryptoMethod = string(neg.NegotiatedCrypto)
	e.Authenticated = neg.Authentication
	e.Encrypted = neg.Encryption
	e.AuthenticatedAs = neg.AuthenticatedUser
	if neg.Authentication {
		e.User = neg.User
	}
	e.Limits = neg.AuthorizationLimits
	e.Credential = neg.Credential
	if neg.ClientConfig != nil {
		e.Command = neg.ClientConfig.AuthorizedCommand()
	}
}

// auditHandshake reports how a server handshake ended. A command the
// AuthorizeCommand callback refused is its caller's to report.
func (a *Authenticator) auditHandshake(ctx context.Context, neg *SecurityNegotiation, err error) {
	if a.auditHook == nil {
		return
	}
	if err != nil {
		var refused *CommandRefusedError
		if errors.As(err, &refused) {
			return
		}
		typ := audit.HandshakeFailed
		if a.auditStage == audit.StageResume {
			typ = audit.SessionResumeFailed
		}
		e := audit.Event{
			Type:    typ,
			Outcome: audit.Failure,
			Reason:  auditReason(ctx, err, a.auditStage),
			Stage:   a.auditStage,
			Err:     err,
		}
		if a.auditCmdKnown {
			e.Command = a.auditCommand
		}
		if typ == audit.SessionResumeFailed {
			e.SessionID = a.resumeID
		}
		sessionEvent(&e, neg)
		a.emit(ctx, e)
		return
	}
	e := audit.Event{Outcome: audit.Success}
	sessionEvent(&e, neg)
	if a.auditStage == audit.StageResume {
		e.Type = audit.SessionResumed
		e.SessionPeer = a.resumedFrom
	} else {
		e.Type = audit.SessionCreated
		e.Expires = a.sessionExpiry
		e.Lease = a.sessionLease
		e.ValidCommands = a.validCommands
	}
	a.emit(ctx, e)
}

// auditAttempt reports one authentication method the server ran.
func (a *Authenticator) auditAttempt(ctx context.Context, method AuthMethod, neg *SecurityNegotiation, err error) {
	if a.auditHook == nil {
		return
	}
	e := audit.Event{
		Type:       audit.AuthAttempt,
		Outcome:    audit.Success,
		AuthMethod: string(method),
	}
	if neg.ClientConfig != nil {
		e.Command = neg.ClientConfig.AuthorizedCommand()
	}
	switch {
	case err != nil:
		e.Outcome = audit.Failure
		e.Reason = auditReason(ctx, err, audit.StageAuthenticate)
		e.Err = err
	case IsUnauthenticatedFQU(neg.User):
		// The method completed without the peer presenting anything, as SSL
		// does for a client with no certificate; the session is then treated
		// as unauthenticated.
		e.Outcome = audit.Failure
		e.Reason = audit.ReasonNoCredential
	default:
		e.AuthenticatedAs = neg.User
		e.Credential = neg.Credential
	}
	a.emit(ctx, e)
}

// certCredential describes a peer's X.509 certificate.
func certCredential(cert *x509.Certificate) *audit.Credential {
	sum := sha256.Sum256(cert.Raw)
	return &audit.Credential{
		CertSubject: cert.Subject.String(),
		CertIssuer:  cert.Issuer.String(),
		CertSerial:  cert.SerialNumber.String(),
		CertSHA256:  hex.EncodeToString(sum[:]),
		Expires:     cert.NotAfter,
	}
}

// scopeList splits a token's space-separated scope claim; nil when it has
// none.
func scopeList(scope string) []string {
	if f := strings.Fields(scope); len(f) > 0 {
		return f
	}
	return nil
}

// tokenCredential describes a token from its claims and its key id.
func tokenCredential(claims map[string]any, keyID string) *audit.Credential {
	str := func(k string) string {
		s, _ := claims[k].(string)
		return s
	}
	c := &audit.Credential{
		Issuer:  str("iss"),
		Subject: str("sub"),
		KeyID:   keyID,
		ID:      str("jti"),
		Scopes:  scopeList(str("scope")),
	}
	if exp, ok := claims["exp"].(float64); ok && exp > 0 {
		c.Expires = time.Unix(int64(exp), 0)
	}
	return c
}
