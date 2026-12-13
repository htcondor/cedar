package stream

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"testing"
)

// replayReader serves the same bytes over and over, so a benchmark can read
// one captured frame b.N times without a sender.
type replayReader struct {
	data []byte
	off  int
}

func (r *replayReader) Read(p []byte) (int, error) {
	if r.off == len(r.data) {
		r.off = 0
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	return n, nil
}

// captureFrames returns what s puts on the wire for the given sends.
func captureFrames(b *testing.B, s *Stream, sends ...[]byte) [][]byte {
	b.Helper()
	var out [][]byte
	for _, data := range sends {
		var buf bytes.Buffer
		s.writer = &buf
		if err := s.SendMessage(context.Background(), data); err != nil {
			b.Fatalf("send: %v", err)
		}
		out = append(out, bytes.Clone(buf.Bytes()))
	}
	return out
}

// BenchmarkReceiveFrame measures ReceiveFrame on frames that have already
// arrived, the case where the cost of buffering is not hidden behind the
// network.
func BenchmarkReceiveFrame(b *testing.B) {
	for _, size := range []int{4 << 10, 64 << 10, 1<<20 - 64} {
		for _, encrypted := range []bool{false, true} {
			name := fmt.Sprintf("size=%d/encrypted=%t", size, encrypted)
			b.Run(name, func(b *testing.B) {
				a, c := net.Pipe()
				defer func() { _ = a.Close(); _ = c.Close() }()
				sender, receiver := NewStream(a), NewStream(c)
				payload := make([]byte, size)
				if _, err := rand.Read(payload); err != nil {
					b.Fatal(err)
				}
				var frame []byte
				if encrypted {
					key := make([]byte, 32)
					if _, err := rand.Read(key); err != nil {
						b.Fatal(err)
					}
					for _, s := range []*Stream{sender, receiver} {
						if err := s.SetSymmetricKey(key); err != nil {
							b.Fatal(err)
						}
					}
					// The first frame carries the IV; replay the second, with
					// the receiver's counter put back before each read.
					frames := captureFrames(b, sender, []byte("first"), payload)
					receiver.reader = bytes.NewReader(frames[0])
					if _, err := receiver.ReceiveFrame(context.Background()); err != nil {
						b.Fatalf("first frame: %v", err)
					}
					frame = frames[1]
				} else {
					// As after a plaintext handshake, the digests are frozen.
					receiver.FinalizeDigests()
					frame = captureFrames(b, sender, payload)[0]
				}
				counter := receiver.decryptCounter
				receiver.reader = &replayReader{data: frame}
				ctx := context.Background()
				b.SetBytes(int64(size))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					receiver.decryptCounter = counter
					got, err := receiver.ReceiveFrame(ctx)
					if err != nil {
						b.Fatal(err)
					}
					if len(got) != size {
						b.Fatalf("got %d bytes, want %d", len(got), size)
					}
				}
			})
		}
	}
}

// BenchmarkReceiveFreshStream measures a new stream reading a 16 MiB
// message in full-size frames, so the cost of the first large frame on a
// connection is included.
func BenchmarkReceiveFreshStream(b *testing.B) {
	const frames = 16
	size := MaxMessageSize
	a, c := net.Pipe()
	defer func() { _ = a.Close(); _ = c.Close() }()
	sender := NewStream(a)
	payload := make([]byte, size)
	frame := captureFrames(b, sender, payload)[0]
	wire := bytes.Repeat(frame, frames)
	ctx := context.Background()
	b.SetBytes(int64(size * frames))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		receiver := NewStream(c)
		receiver.FinalizeDigests()
		receiver.reader = bytes.NewReader(wire)
		for j := 0; j < frames; j++ {
			got, err := receiver.ReceiveFrame(ctx)
			if err != nil {
				b.Fatal(err)
			}
			if len(got) != size {
				b.Fatalf("got %d bytes, want %d", len(got), size)
			}
		}
	}
}

var _ io.Reader = (*replayReader)(nil)
