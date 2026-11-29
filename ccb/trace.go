package ccb

import (
	"context"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/rpctrace"
)

// AttrCCBTraceParent is a W3C traceparent a broker may add to the CCB_REQUEST
// it forwards to a registered target over the registration connection. That
// connection carries many requests after one handshake, so the requester's
// trace context, which rode in the requester's own handshake with the broker,
// has no other way to reach the target. A C++ broker builds a fresh ad and
// does not forward it; a C++ target ignores it.
const AttrCCBTraceParent = "CCBTraceParent"

// SetTraceParent writes t into ad as AttrCCBTraceParent, when t is valid and
// sampled, and reports whether it did.
func SetTraceParent(ad *classad.ClassAd, t rpctrace.TraceContext) bool {
	if !t.IsValid() || !t.Sampled() {
		return false
	}
	_ = ad.Set(AttrCCBTraceParent, t.TraceParent())
	return true
}

// TraceParentFromAd reads AttrCCBTraceParent from ad, if it holds a
// well-formed traceparent.
func TraceParentFromAd(ad *classad.ClassAd) (rpctrace.TraceContext, bool) {
	v, ok := ad.EvaluateAttrString(AttrCCBTraceParent)
	if !ok {
		return rpctrace.TraceContext{}, false
	}
	return rpctrace.ParseTraceParent(v)
}

// DialMode is how a CCB dial reached its target.
type DialMode uint8

const (
	// ModeStandard: the broker asked the target to connect back to us.
	ModeStandard DialMode = iota + 1
	// ModeStreaming: the broker relays the connection on the request socket.
	ModeStreaming
	// ModeNested: a multi-hop contact, relayed through brokers that are
	// themselves reached by CCB.
	ModeNested
)

func (m DialMode) String() string {
	switch m {
	case ModeStandard:
		return "standard"
	case ModeStreaming:
		return "streaming"
	case ModeNested:
		return "nested"
	}
	return "unknown"
}

// DialInfo describes how a successful Dial reached its target, for
// DialOptions.Info.
type DialInfo struct {
	// Broker is the address of the broker whose attempt won.
	Broker string
	// Mode is how that broker reached the target.
	Mode DialMode
	// BrokersTried is how many broker attempts Dial started.
	BrokersTried int
	// BrokerDial is the time to connect to the winning broker and complete
	// the security handshake with it.
	BrokerDial time.Duration
	// BrokerReply is the time from sending the request to the broker's
	// reply. In standard mode the reverse connection may arrive first, and
	// then it is 0. In streaming mode it includes the relayed hello.
	BrokerReply time.Duration
	// AcceptWait is, in standard mode, the time from sending the request to
	// accepting the target's reverse connection.
	AcceptWait time.Duration
}

// TracedReverseConnect describes a reverse connection a Listener is about to
// make for a CCB_REQUEST, for ListenerConfig.TraceReverseConnect.
type TracedReverseConnect struct {
	// Broker is the broker the request came through.
	Broker string
	// Proxied is a streaming-mode request, dialed back to the broker.
	Proxied bool
	// Trace is the trace context the broker forwarded (AttrCCBTraceParent),
	// zero when it forwarded none.
	Trace rpctrace.TraceContext
	// TraceProtected reports whether the registration connection the request
	// arrived on is encrypted, and so integrity-protected: a trace context
	// read from it is the broker's word, unaltered. The broker is one this
	// daemon chose to register with, but whether it is trusted to name the
	// parent span is the hook's decision.
	TraceProtected bool
}

// ReverseConnectResult is what a traced reverse connection did.
type ReverseConnectResult struct {
	// Class is ErrorNone, or ErrorDial when the connection or the hello
	// failed.
	Class rpctrace.ErrorClass
	// Dial is the time to connect to the requester (or, proxied, the broker).
	Dial time.Duration
	// HelloWritten reports that the reverse-connect hello was sent, and
	// Hello the time it took.
	HelloWritten bool
	Hello        time.Duration
}

// traceReverseConnect calls ListenerConfig.TraceReverseConnect, if set, with
// a context that carries the request's trace context when it is protected.
func (r *brokerReg) traceReverseConnect(ctx context.Context, req TracedReverseConnect) func(ReverseConnectResult) {
	h := r.cfg.TraceReverseConnect
	if h == nil {
		return nil
	}
	if req.TraceProtected && req.Trace.IsValid() {
		ctx = rpctrace.ContextWithTraceContext(ctx, req.Trace)
	}
	return h(ctx, req)
}
