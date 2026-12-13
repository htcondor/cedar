package stream

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
)

// recordingBudget is a ReceiveBudget that records what a stream reserves and
// can refuse past a limit.
type recordingBudget struct {
	mu       sync.Mutex
	limit    int // refuse a reservation that would take held past this; 0 = never
	held     int
	peak     int
	reserves []int
	refusals int
}

var errBudgetFull = errors.New("budget full")

func (b *recordingBudget) Reserve(n int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit > 0 && b.held+n > b.limit {
		b.refusals++
		return errBudgetFull
	}
	b.held += n
	b.peak = max(b.peak, b.held)
	b.reserves = append(b.reserves, n)
	return nil
}

func (b *recordingBudget) Release(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held -= n
}

func (b *recordingBudget) state() (held, peak int, reserves []int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.held, b.peak, append([]int(nil), b.reserves...)
}

// frameHeader returns a frame header declaring n body bytes.
func frameHeader(end byte, n int) []byte {
	h := make([]byte, NormalHeaderSize)
	h[0] = end
	binary.BigEndian.PutUint32(h[1:], uint32(n))
	return h
}

// feed writes the given chunks to w and then closes it, reporting the write
// error (if any) on the returned channel.
func feed(w net.Conn, chunks ...[]byte) <-chan error {
	errc := make(chan error, 1)
	go func() {
		defer func() { _ = w.Close() }()
		for _, c := range chunks {
			if _, err := w.Write(c); err != nil {
				errc <- err
				return
			}
		}
		errc <- nil
	}()
	return errc
}

// A frame's buffer grows with the bytes that arrive, not with the length its
// header declares: a peer that sends a header for a large frame and only part
// of its body makes the reader hold about what it sent, and the read that
// fails when the connection closes releases all of it.
func TestFrameBufferTracksBytesReceived(t *testing.T) {
	const declared = 900 * 1024
	for _, sent := range []int{0, 1000, initialFrameBuffer + 1, 100 * 1024, 500 * 1024} {
		a, b := net.Pipe()
		s := NewStream(b)
		budget := &recordingBudget{}
		s.SetReceiveBudget(budget)

		errc := feed(a, frameHeader(EndFlagComplete, declared), make([]byte, sent))
		_, err := s.ReceiveFrame(context.Background())
		if err == nil {
			t.Fatalf("sent %d of %d bytes: read succeeded", sent, declared)
		}
		if werr := <-errc; werr != nil {
			t.Fatalf("sent %d: write: %v", sent, werr)
		}
		_ = b.Close()

		held, peak, _ := budget.state()
		// The frame's buffer is at most twice what arrived; while it grows,
		// the old buffer and the new one are both held.
		if bound := max(initialFrameBuffer, 3*sent); peak > bound {
			t.Errorf("sent %d of %d bytes: held up to %d, want at most %d", sent, declared, peak, bound)
		}
		if held != 0 || s.BufferedBytes() != 0 {
			t.Errorf("sent %d: after the failed read the budget holds %d and the stream %d, want 0", sent, held, s.BufferedBytes())
		}
	}
}

// A frame that arrives in full is returned whole, its buffer grown in steps
// on a fresh stream and allocated at once for a frame no larger than one the
// stream has already received.
func TestFrameBufferGrowthAndReuseOfSize(t *testing.T) {
	const n = 200 * 1024
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	s := NewStream(b)
	budget := &recordingBudget{}
	s.SetReceiveBudget(budget)

	body := make([]byte, n)
	for i := range body {
		body[i] = byte(i)
	}
	errc := feed(a,
		frameHeader(EndFlagComplete, n), body,
		frameHeader(EndFlagComplete, n), body)

	for i := 0; i < 2; i++ {
		got, err := s.ReceiveFrame(context.Background())
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if len(got) != n || got[n-1] != body[n-1] || got[initialFrameBuffer] != body[initialFrameBuffer] {
			t.Fatalf("frame %d: got %d bytes that differ from those sent", i, len(got))
		}
	}
	if err := <-errc; err != nil {
		t.Fatalf("write: %v", err)
	}
	held, _, reserves := budget.state()
	want := []int{initialFrameBuffer, 2 * initialFrameBuffer, 4 * initialFrameBuffer, n, n}
	if len(reserves) != len(want) {
		t.Fatalf("reservations %v, want %v", reserves, want)
	}
	for i := range want {
		if reserves[i] != want[i] {
			t.Fatalf("reservations %v, want %v", reserves, want)
		}
	}
	if held != 0 {
		t.Errorf("budget holds %d after both messages completed, want 0", held)
	}
}

// A message over the stream's limit is refused at the frame header that would
// take it over, before any of that frame's body is read or buffered -- for a
// single frame and for one made of several.
func TestMessageLimitRefusesOversizedMessage(t *testing.T) {
	const limit = 1000
	cases := []struct {
		name   string
		frames [][]byte
		ok     int // frames read before the refusal
	}{
		{"one frame", [][]byte{frameHeader(EndFlagComplete, limit+1), make([]byte, limit+1)}, 0},
		{"two frames", [][]byte{
			frameHeader(EndFlagPartial, 600), make([]byte, 600),
			frameHeader(EndFlagComplete, 600), make([]byte, 600),
		}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer func() { _ = b.Close() }()
			s := NewStream(b)
			s.SetMessageLimit(limit)
			budget := &recordingBudget{}
			s.SetReceiveBudget(budget)
			errc := feed(a, tc.frames...)

			for i := 0; i < tc.ok; i++ {
				if _, _, err := s.ReceiveFrameWithEnd(context.Background()); err != nil {
					t.Fatalf("frame %d: %v", i, err)
				}
			}
			_, before, _ := budget.state()
			_, _, err := s.ReceiveFrameWithEnd(context.Background())
			if !errors.Is(err, ErrMessageTooLarge) {
				t.Fatalf("read = %v, want ErrMessageTooLarge", err)
			}
			_ = b.Close()
			if err := <-errc; err != nil && !errors.Is(err, io.ErrClosedPipe) {
				t.Errorf("write: %v", err)
			}
			held, peak, _ := budget.state()
			if peak != before {
				t.Errorf("the refused frame was buffered: peak %d, was %d before it", peak, before)
			}
			if held != 0 {
				t.Errorf("budget holds %d after the refusal, want 0", held)
			}
		})
	}
}

// The limit applies to each message, not to the stream: messages that each
// fit are all read, and lifting the limit lets a large one through.
func TestMessageLimitIsPerMessageAndLifts(t *testing.T) {
	const limit = 1000
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	s := NewStream(b)
	s.SetMessageLimit(limit)

	big := MaxMessageSize - 1
	errc := feed(a,
		frameHeader(EndFlagPartial, 400), make([]byte, 400),
		frameHeader(EndFlagComplete, 600), make([]byte, 600),
		frameHeader(EndFlagComplete, limit), make([]byte, limit),
		frameHeader(EndFlagPartial, big), make([]byte, big),
		frameHeader(EndFlagComplete, big), make([]byte, big))

	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, _, err := s.ReceiveFrameWithEnd(ctx); err != nil {
			t.Fatalf("frame %d within the limit: %v", i, err)
		}
	}
	s.SetMessageLimit(0)
	got, err := s.ReceiveCompleteMessage(ctx)
	if err != nil {
		t.Fatalf("large message after lifting the limit: %v", err)
	}
	if len(got) != 2*big {
		t.Errorf("large message is %d bytes, want %d", len(got), 2*big)
	}
	if err := <-errc; err != nil {
		t.Fatalf("write: %v", err)
	}
}

// A message's frames stay reserved until the frame that ends it is returned.
func TestBudgetHeldUntilEndOfMessage(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	s := NewStream(b)
	budget := &recordingBudget{}
	s.SetReceiveBudget(budget)
	errc := feed(a,
		frameHeader(EndFlagPartial, 100), make([]byte, 100),
		frameHeader(EndFlagPartial, 200), make([]byte, 200),
		frameHeader(EndFlagComplete, 300), make([]byte, 300))

	ctx := context.Background()
	for i, want := range []int{100, 300, 0} {
		if _, _, err := s.ReceiveFrameWithEnd(ctx); err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		held, _, _ := budget.state()
		if held != want || s.BufferedBytes() != want {
			t.Errorf("after frame %d the budget holds %d and the stream reports %d, want %d", i, held, s.BufferedBytes(), want)
		}
	}
	if err := <-errc; err != nil {
		t.Fatalf("write: %v", err)
	}
}

// Detaching the budget mid-message returns what the stream holds against it,
// and a budget's refusal fails the read and releases everything.
func TestBudgetDetachAndRefusal(t *testing.T) {
	t.Run("detach", func(t *testing.T) {
		a, b := net.Pipe()
		defer func() { _ = b.Close() }()
		s := NewStream(b)
		budget := &recordingBudget{}
		s.SetReceiveBudget(budget)
		errc := feed(a,
			frameHeader(EndFlagPartial, 100), make([]byte, 100),
			frameHeader(EndFlagComplete, 100), make([]byte, 100))
		if _, _, err := s.ReceiveFrameWithEnd(context.Background()); err != nil {
			t.Fatal(err)
		}
		s.SetReceiveBudget(nil)
		if held, _, _ := budget.state(); held != 0 {
			t.Errorf("detached budget still holds %d", held)
		}
		// The rest of the message reads without it.
		if _, _, err := s.ReceiveFrameWithEnd(context.Background()); err != nil {
			t.Fatal(err)
		}
		if held, _, reserves := budget.state(); held != 0 || len(reserves) != 1 {
			t.Errorf("detached budget used after detaching: holds %d, reservations %v", held, reserves)
		}
		if err := <-errc; err != nil {
			t.Errorf("write: %v", err)
		}
	})
	t.Run("refusal", func(t *testing.T) {
		a, b := net.Pipe()
		defer func() { _ = b.Close() }()
		s := NewStream(b)
		budget := &recordingBudget{limit: 3 * initialFrameBuffer}
		s.SetReceiveBudget(budget)
		const n = 500 * 1024
		errc := feed(a,
			frameHeader(EndFlagPartial, 1000), make([]byte, 1000),
			frameHeader(EndFlagComplete, n), make([]byte, n))
		if _, _, err := s.ReceiveFrameWithEnd(context.Background()); err != nil {
			t.Fatal(err)
		}
		_, _, err := s.ReceiveFrameWithEnd(context.Background())
		if !errors.Is(err, ErrBufferRefused) || !errors.Is(err, errBudgetFull) {
			t.Fatalf("read = %v, want ErrBufferRefused wrapping the budget's error", err)
		}
		_ = b.Close()
		if err := <-errc; err != nil && !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("write: %v", err)
		}
		if held, _, _ := budget.state(); held != 0 || s.BufferedBytes() != 0 {
			t.Errorf("after the refusal the budget holds %d and the stream %d, want 0", held, s.BufferedBytes())
		}
	})
}

// A frame cut off part-way through its body is an unexpected EOF, wherever
// the cut falls relative to the buffer's growth.
func TestTruncatedFrameBodyIsUnexpectedEOF(t *testing.T) {
	a, b := net.Pipe()
	s := NewStream(b)
	errc := feed(a, frameHeader(EndFlagComplete, 2*initialFrameBuffer), make([]byte, initialFrameBuffer))
	_, err := s.ReceiveFrame(context.Background())
	if werr := <-errc; werr != nil {
		t.Fatalf("feeding the truncated frame: %v", werr)
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated frame body: err = %v, want io.ErrUnexpectedEOF", err)
	}
}
