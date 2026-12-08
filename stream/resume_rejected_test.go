package stream

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// keyedPair returns two ends of a connection keyed with clientKey and
// serverKey, the client end counting calls to its OnResumedSessionRejected
// callback in *calls.
func keyedPair(t *testing.T, clientKey, serverKey []byte, calls *int) (client, server *Stream) {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	client, server = NewStream(c), NewStream(s)
	if err := client.SetSymmetricKey(clientKey); err != nil {
		t.Fatal(err)
	}
	if err := server.SetSymmetricKey(serverKey); err != nil {
		t.Fatal(err)
	}
	client.OnResumedSessionRejected(func() { *calls++ })
	return client, server
}

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

var (
	keyA = bytes.Repeat([]byte{0xA1}, 32)
	keyB = bytes.Repeat([]byte{0xB2}, 32)
)

// The peer cannot decrypt our first message and closes: the client's read
// says so, and its callback runs once.
func TestResumeRejectedWhenPeerCannotDecrypt(t *testing.T) {
	ctx := testCtx(t)
	calls := 0
	client, server := keyedPair(t, keyA, keyB, &calls)

	go func() {
		_, err := server.ReceiveFrame(ctx)
		if err == nil || !server.FirstFrameUndecryptable() {
			t.Errorf("server read: %v, undecryptable=%t", err, server.FirstFrameUndecryptable())
		}
		_ = server.Close()
	}()
	if err := client.SendMessage(ctx, []byte("request")); err != nil {
		t.Fatal(err)
	}
	_, err := client.ReceiveFrame(ctx)
	if !errors.Is(err, ErrResumedSessionRejected) {
		t.Fatalf("client read: %v, want ErrResumedSessionRejected", err)
	}
	if calls != 1 {
		t.Fatalf("callback ran %d times, want 1", calls)
	}
	if _, err := client.ReceiveFrame(ctx); errors.Is(err, ErrResumedSessionRejected) || calls != 1 {
		t.Fatalf("second read: %v, calls %d: the rejection is reported once", err, calls)
	}
}

// Once a frame from the peer decrypts, the key is good: a later close is just
// a close.
func TestResumeRejectedClearedByAnswer(t *testing.T) {
	ctx := testCtx(t)
	calls := 0
	client, server := keyedPair(t, keyA, keyA, &calls)

	go func() {
		if _, err := server.ReceiveFrame(ctx); err != nil {
			t.Errorf("server read: %v", err)
		}
		if err := server.SendMessage(ctx, []byte("answer")); err != nil {
			t.Errorf("server send: %v", err)
		}
		_ = server.Close()
	}()
	if err := client.SendMessage(ctx, []byte("request")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReceiveFrame(ctx); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if _, err := client.ReceiveFrame(ctx); err == nil || errors.Is(err, ErrResumedSessionRejected) {
		t.Fatalf("read after close: %v, want a plain error", err)
	}
	if calls != 0 {
		t.Fatalf("callback ran %d times, want 0", calls)
	}
}

// A close before we sent anything says nothing about the key.
func TestResumeRejectedNeedsASentMessage(t *testing.T) {
	ctx := testCtx(t)
	calls := 0
	client, server := keyedPair(t, keyA, keyB, &calls)
	_ = server.Close()
	if _, err := client.ReceiveFrame(ctx); err == nil || errors.Is(err, ErrResumedSessionRejected) {
		t.Fatalf("client read: %v, want a plain error", err)
	}
	if calls != 0 {
		t.Fatalf("callback ran %d times, want 0", calls)
	}
}

// Our own close, or our own deadline, is not the peer's rejection.
func TestResumeRejectedIgnoresOurOwnClose(t *testing.T) {
	calls := 0
	client, server := keyedPair(t, keyA, keyB, &calls)
	ctx := testCtx(t)
	go func() { _, _ = server.ReceiveFrame(ctx) }()
	if err := client.SendMessage(ctx, []byte("request")); err != nil {
		t.Fatal(err)
	}

	short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := client.ReceiveFrame(short); err == nil || errors.Is(err, ErrResumedSessionRejected) {
		t.Fatalf("read past our deadline: %v, want a plain error", err)
	}
	_ = client.Close()
	if _, err := client.ReceiveFrame(ctx); err == nil || errors.Is(err, ErrResumedSessionRejected) {
		t.Fatalf("read after our close: %v, want a plain error", err)
	}
	if calls != 0 {
		t.Fatalf("callback ran %d times, want 0", calls)
	}
}
