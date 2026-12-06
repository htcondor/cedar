package message

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/PelicanPlatform/classad/classad"
)

// editingStream is a MockStream that runs onFlush once, at the first frame
// written: the point where PutClassAd has written the expression count and some
// of the expressions, and has more to go.
type editingStream struct {
	*MockStream
	onFlush func()
}

func (s *editingStream) WriteFrame(ctx context.Context, data []byte, isEOM bool) error {
	if s.onFlush != nil {
		s.onFlush()
		s.onFlush = nil
	}
	return s.MockStream.WriteFrame(ctx, data, isEOM)
}

// TestPutClassAdCountMatchesExpressionsWritten removes an attribute from the ad
// after PutClassAd has written the count and before it reaches that attribute.
// The count must still equal the expressions on the wire. An expression one
// short leaves the reader taking MyType for the last expression -- "failed to
// parse expression 68 (expected 69; expression contents 'Job')" -- and the rest
// of the stream misaligned.
func TestPutClassAdCountMatchesExpressionsWritten(t *testing.T) {
	ctx := context.Background()
	const n = 100
	ad := classad.New()
	ad.InsertAttrString("MyType", "Job")
	pad := strings.Repeat("x", 1024) // ~100 KiB in all: several frames
	for i := range n {
		ad.InsertAttrString(fmt.Sprintf("A%03d", i), pad)
	}
	last := fmt.Sprintf("A%03d", n-1) // sorts last, so it is unsent at the first flush

	s := &editingStream{MockStream: NewMockStream(false)}
	s.onFlush = func() { ad.Delete(last) }
	enc := NewMessageForStream(s)
	if err := enc.PutClassAd(ctx, ad); err != nil {
		t.Fatalf("PutClassAd: %v", err)
	}
	if err := enc.FinishMessage(ctx); err != nil {
		t.Fatalf("FinishMessage: %v", err)
	}
	if s.onFlush != nil {
		t.Fatal("the ad was written in one frame; the test needs a flush partway through")
	}

	got, err := NewMessageFromStream(s.MockStream).GetClassAd(ctx)
	if err != nil {
		t.Fatalf("GetClassAd: %v", err)
	}
	if mt, _ := got.EvaluateAttrString("MyType"); mt != "Job" {
		t.Errorf("MyType = %q, want Job", mt)
	}
	// The ad as it was when the count was written: the attribute removed after
	// that still goes out, with the value it had.
	if v, ok := got.EvaluateAttrString(last); !ok || v != pad {
		t.Errorf("%s missing or wrong after a removal mid-send (ok=%v)", last, ok)
	}
}
