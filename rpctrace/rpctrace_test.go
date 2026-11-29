package rpctrace

import (
	"context"
	"testing"
)

var example = TraceContext{
	TraceID: [16]byte{0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36},
	SpanID:  [8]byte{0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7},
	Flags:   0x01,
}

// The W3C specification's own example.
const exampleHeader = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

func TestTraceParentFormat(t *testing.T) {
	if got := example.TraceParent(); got != exampleHeader {
		t.Errorf("TraceParent() = %q, want %q", got, exampleHeader)
	}
}

func TestParseTraceParent(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want TraceContext
		ok   bool
	}{
		{exampleHeader, example, true},
		{"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00", TraceContext{TraceID: example.TraceID, SpanID: example.SpanID}, true},
		{"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-future", example, true},
		{"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", example, true},
		{"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra", TraceContext{}, false},
		{"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01x", TraceContext{}, false},
		{"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", TraceContext{}, false},
		{"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01", TraceContext{}, false},
		{"00-00000000000000000000000000000000-00f067aa0ba902b7-01", TraceContext{}, false},
		{"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", TraceContext{}, false},
		{"00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", TraceContext{}, false},
		{"00-4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7-01", TraceContext{}, false},
		{"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7_01", TraceContext{}, false},
		{"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0g", TraceContext{}, false},
		{"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-", TraceContext{}, false},
		{"", TraceContext{}, false},
	} {
		got, ok := ParseTraceParent(tt.in)
		if ok != tt.ok || got != tt.want {
			t.Errorf("ParseTraceParent(%q) = %x, %v; want %x, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	for _, flags := range []byte{0, 1, 0xa5} {
		tc := example
		tc.Flags = flags
		got, ok := ParseTraceParent(tc.TraceParent())
		if !ok || got != tc {
			t.Errorf("round trip of %x = %x, %v", tc, got, ok)
		}
	}
}

func TestValidSampled(t *testing.T) {
	if !example.IsValid() || !example.Sampled() {
		t.Error("example should be valid and sampled")
	}
	tc := example
	tc.Flags = 0x02
	if tc.Sampled() {
		t.Error("flags 0x02 is not sampled")
	}
	if (TraceContext{SpanID: example.SpanID}).IsValid() || (TraceContext{TraceID: example.TraceID}).IsValid() {
		t.Error("a zero trace or span id is not valid")
	}
}

func TestContextRoundTrip(t *testing.T) {
	ctx := context.Background()
	if _, ok := TraceContextFromContext(ctx); ok {
		t.Error("empty context carries a trace context")
	}
	got, ok := TraceContextFromContext(ContextWithTraceContext(ctx, example))
	if !ok || got != example {
		t.Errorf("TraceContextFromContext = %x, %v", got, ok)
	}
}

func TestErrorClassString(t *testing.T) {
	want := map[ErrorClass]string{
		ErrorNone: "ok", ErrorDial: "dial", ErrorHandshake: "handshake", ErrorDenied: "denied",
		ErrorCanceled: "canceled", ErrorHandler: "handler", ErrorClass(200): "unknown",
	}
	for c, s := range want {
		if c.String() != s {
			t.Errorf("%d.String() = %q, want %q", c, c.String(), s)
		}
	}
}

func BenchmarkTraceParent(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		_ = example.TraceParent()
	}
}
