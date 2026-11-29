// Package rpctrace carries a caller's trace context across a CEDAR command, so
// the server's work can be recorded as a child of the client's span.
//
// cedar does not import a tracing library. It defines the W3C trace context it
// carries (TraceContext), how a process hands one to cedar and gets one back
// (ContextWithTraceContext, TraceContextFromContext), and the outcome classes
// its client and server trace hooks report (ErrorClass). The embedder, which
// owns the OpenTelemetry dependency, converts at the edge and records spans.
//
// See protocol/RPC_TRACING.md for where the context rides on the wire and which
// commands can carry it.
package rpctrace

import "context"

// TraceContext is a W3C trace context in binary form: the identity of the
// caller's span.
//
// The fields are laid out as OpenTelemetry's trace.TraceID, trace.SpanID and
// trace.TraceFlags are, so converting in either direction copies arrays and
// allocates nothing.
type TraceContext struct {
	TraceID [16]byte
	SpanID  [8]byte
	Flags   byte // W3C trace-flags; bit 0 is "sampled"
}

// IsValid reports whether t identifies a span: W3C treats an all-zero trace ID
// or span ID as absent.
func (t TraceContext) IsValid() bool {
	return t.TraceID != [16]byte{} && t.SpanID != [8]byte{}
}

// Sampled reports whether the caller chose to record this trace.
func (t TraceContext) Sampled() bool { return t.Flags&0x01 != 0 }

const hexDigits = "0123456789abcdef"

// TraceParentLen is the length of a version-00 traceparent:
// "00-" + 32 hex + "-" + 16 hex + "-" + 2 hex.
const TraceParentLen = 55

// TraceParent formats t as a W3C traceparent header value, version 00:
// "00-<trace-id>-<span-id>-<flags>" in lower-case hex.
func (t TraceContext) TraceParent() string {
	var b [TraceParentLen]byte
	b[0], b[1], b[2] = '0', '0', '-'
	i := 3
	for _, c := range t.TraceID {
		b[i], b[i+1] = hexDigits[c>>4], hexDigits[c&0x0f]
		i += 2
	}
	b[i] = '-'
	i++
	for _, c := range t.SpanID {
		b[i], b[i+1] = hexDigits[c>>4], hexDigits[c&0x0f]
		i += 2
	}
	b[i] = '-'
	b[i+1], b[i+2] = hexDigits[t.Flags>>4], hexDigits[t.Flags&0x0f]
	return string(b[:])
}

// ParseTraceParent parses a W3C traceparent header value. It accepts version 00
// exactly, and a later version when its first 55 characters have version 00's
// layout and anything after them starts with '-', as the W3C specification
// asks of a version it does not know. Version ff, upper-case hex and an
// all-zero trace or span ID are refused.
func ParseTraceParent(s string) (TraceContext, bool) {
	var t TraceContext
	if len(s) < TraceParentLen {
		return t, false
	}
	ver, ok := hexByte(s[0], s[1])
	if !ok || ver == 0xff {
		return t, false
	}
	if ver == 0 && len(s) != TraceParentLen {
		return t, false
	}
	if len(s) > TraceParentLen && s[TraceParentLen] != '-' {
		return t, false
	}
	if s[2] != '-' || s[35] != '-' || s[52] != '-' {
		return t, false
	}
	for i := range t.TraceID {
		if t.TraceID[i], ok = hexByte(s[3+2*i], s[4+2*i]); !ok {
			return TraceContext{}, false
		}
	}
	for i := range t.SpanID {
		if t.SpanID[i], ok = hexByte(s[36+2*i], s[37+2*i]); !ok {
			return TraceContext{}, false
		}
	}
	if t.Flags, ok = hexByte(s[53], s[54]); !ok {
		return TraceContext{}, false
	}
	if !t.IsValid() {
		return TraceContext{}, false
	}
	return t, true
}

func hexByte(hi, lo byte) (byte, bool) {
	h, ok1 := hexNibble(hi)
	l, ok2 := hexNibble(lo)
	return h<<4 | l, ok1 && ok2
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	}
	return 0, false
}

type traceContextKey struct{}

// ContextWithTraceContext returns ctx carrying t. The server does this for the
// handler of a command whose trace context it trusts.
func ContextWithTraceContext(ctx context.Context, t TraceContext) context.Context {
	return context.WithValue(ctx, traceContextKey{}, t)
}

// TraceContextFromContext returns the trace context carried by ctx, if any.
//
// Its signature matches security.SecurityConfig.TraceContext, so a process
// that both serves and calls CEDAR commands can forward a trusted incoming
// trace to its own calls with TraceContext: rpctrace.TraceContextFromContext
// and no tracing library.
func TraceContextFromContext(ctx context.Context) (TraceContext, bool) {
	t, ok := ctx.Value(traceContextKey{}).(TraceContext)
	return t, ok
}

// ErrorClass is a traced command's outcome, coarse enough to be a span
// attribute.
type ErrorClass uint8

const (
	// ErrorNone is a command that completed.
	ErrorNone ErrorClass = iota
	// ErrorDial is a client that could not connect: TCP, shared port or CCB.
	ErrorDial
	// ErrorHandshake is a security negotiation, authentication or session
	// resumption that failed.
	ErrorHandshake
	// ErrorDenied is a command the server refused: an authorization failure,
	// an unregistered command, or a session that does not meet the command's
	// security level.
	ErrorDenied
	// ErrorCanceled is a command whose context ended first.
	ErrorCanceled
	// ErrorHandler is a server handler that returned an error.
	ErrorHandler
)

func (c ErrorClass) String() string {
	switch c {
	case ErrorNone:
		return "ok"
	case ErrorDial:
		return "dial"
	case ErrorHandshake:
		return "handshake"
	case ErrorDenied:
		return "denied"
	case ErrorCanceled:
		return "canceled"
	case ErrorHandler:
		return "handler"
	}
	return "unknown"
}
