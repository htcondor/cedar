package ccb

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/htcondor/cedar/addresses"
	"github.com/htcondor/cedar/rpctrace"
	"github.com/htcondor/cedar/stream"
)

var ccbTrace = rpctrace.TraceContext{
	TraceID: [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
	SpanID:  [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
	Flags:   1,
}

// TestDialInfo: a standard-mode Dial reports the broker that answered, the
// mode and the phase times.
func TestDialInfo(t *testing.T) {
	dead := startDeadBroker(t)
	defer dead.stop()
	work := startFakeBroker(t)
	defer work.stop()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var info DialInfo
	conn, err := Dial(ctx, []addresses.CCBContact{dead.contact(), work.contact()}, DialOptions{
		Security:   plaintextSec(),
		ListenAddr: "127.0.0.1:0",
		Stagger:    50 * time.Millisecond, // the dead broker never answers; start the next one soon
		Info:       &info,
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = conn.Close()
	if info.Broker != work.addr || info.Mode != ModeStandard || info.BrokerDial <= 0 || info.AcceptWait <= 0 {
		t.Errorf("DialInfo = %+v, want broker %s, standard, phase times", info, work.addr)
	}
	if info.BrokersTried < 1 || info.BrokersTried > 2 {
		t.Errorf("BrokersTried = %d", info.BrokersTried)
	}
}

func TestTraceParentAd(t *testing.T) {
	ad := NewAd(map[string]any{AttrCommand: CommandRequest})
	unsampled := ccbTrace
	unsampled.Flags = 0
	if SetTraceParent(ad, unsampled) {
		t.Error("an unsampled trace was written")
	}
	if _, ok := TraceParentFromAd(ad); ok {
		t.Error("read a trace from an ad without one")
	}
	if !SetTraceParent(ad, ccbTrace) {
		t.Fatal("a sampled trace was not written")
	}
	if got, ok := TraceParentFromAd(ad); !ok || got != ccbTrace {
		t.Errorf("TraceParentFromAd = %x, %v", got, ok)
	}
	_ = ad.Set(AttrCCBTraceParent, "not a traceparent")
	if _, ok := TraceParentFromAd(ad); ok {
		t.Error("a malformed traceparent was accepted")
	}
}

// TestTraceReverseConnect: the listener reports a reverse connection to its
// hook, with the trace context the broker forwarded, put on ctx only when the
// registration connection is protected; the handler sees it in InboundMeta.
func TestTraceReverseConnect(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Close() }()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	for _, protected := range []bool{false, true} {
		type traced struct {
			req   TracedReverseConnect
			onCtx bool
			res   ReverseConnectResult
		}
		got := make(chan traced, 1)
		metas := make(chan InboundMeta, 1)
		cfg := &ListenerConfig{
			DialTimeout: 5 * time.Second,
			Handler:     func(conn net.Conn, m InboundMeta) { metas <- m; _ = conn.Close() },
			TraceReverseConnect: func(ctx context.Context, req TracedReverseConnect) func(ReverseConnectResult) {
				_, on := rpctrace.TraceContextFromContext(ctx)
				return func(res ReverseConnectResult) { got <- traced{req, on, res} }
			},
		}
		brokerEnd, listenerEnd := net.Pipe()
		r := &brokerReg{addr: "broker", cfg: cfg, stream: stream.NewStream(listenerEnd), encrypted: protected}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		ad := NewAd(map[string]any{
			AttrCommand:   CommandRequest,
			AttrMyAddress: "<" + target.Addr().String() + ">",
			AttrClaimID:   "connect-id",
			AttrRequestID: "1",
		})
		SetTraceParent(ad, ccbTrace)
		go r.handleRequest(ctx, ad)
		if _, err := ReadControlAd(ctx, stream.NewStream(brokerEnd)); err != nil {
			t.Fatalf("reading the request result: %v", err)
		}
		tr := <-got
		m := <-metas
		if tr.req.Trace != ccbTrace || tr.req.TraceProtected != protected || tr.onCtx != protected {
			t.Errorf("protected=%v: hook saw %+v, trace on ctx %v", protected, tr.req, tr.onCtx)
		}
		if tr.res.Class != rpctrace.ErrorNone || !tr.res.HelloWritten || tr.res.Dial <= 0 {
			t.Errorf("protected=%v: result %+v", protected, tr.res)
		}
		if m.Trace != ccbTrace || m.TraceProtected != protected {
			t.Errorf("protected=%v: InboundMeta %+v", protected, m)
		}
		cancel()
		_ = brokerEnd.Close()
		_ = listenerEnd.Close()
	}
}
