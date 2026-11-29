package security

import (
	"context"
	"testing"

	"github.com/htcondor/cedar/rpctrace"
)

// TestOutgoingTraceNoAllocations: with no TraceContext hook, or one that
// returns an unsampled context, deciding what to send allocates nothing.
func TestOutgoingTraceNoAllocations(t *testing.T) {
	ctx := context.Background()
	unsampled := rpctrace.TraceContext{TraceID: [16]byte{1}, SpanID: [8]byte{1}}
	for name, cfg := range map[string]*SecurityConfig{
		"no hook":   {},
		"unsampled": {TraceContext: func(context.Context) (rpctrace.TraceContext, bool) { return unsampled, true }},
	} {
		var sent bool
		if n := testing.AllocsPerRun(1000, func() { _, sent = cfg.outgoingTrace(ctx) }); n != 0 || sent {
			t.Errorf("%s: %v allocs, sent=%v; want 0 and not sent", name, n, sent)
		}
	}
}
