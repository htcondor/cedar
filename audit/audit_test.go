package audit

import (
	"context"
	"sync"
	"testing"
)

func TestSessionRef(t *testing.T) {
	key := []byte("k")
	a, b := SessionRef(key, "host:1:2:3"), SessionRef(key, "host:1:2:3")
	if a != b || len(a) != 32 {
		t.Fatalf("SessionRef = %q, %q; want equal 32-hex-digit refs", a, b)
	}
	if a == SessionRef(key, "host:1:2:4") || a == SessionRef([]byte("other"), "host:1:2:3") {
		t.Error("different ids or keys gave the same ref")
	}
	if SessionRef(key, "") != "" {
		t.Error("an empty id has a ref")
	}
}

func TestEmit(t *testing.T) {
	Emit(context.Background(), nil, Event{Type: AuthzAllowed}) // no hook: no panic
	var got Event
	Emit(context.Background(), func(_ context.Context, e Event) { got = e }, Event{Type: AuthzAllowed})
	if got.Type != AuthzAllowed || got.Time.IsZero() {
		t.Errorf("hook got %+v, want the event with its time stamped", got)
	}
}

func TestCounter(t *testing.T) {
	var c Counter
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				c.Record(context.Background(), Event{Type: AuthzAllowed, Outcome: Success})
				c.Record(context.Background(), Event{Type: AuthzDenied, Outcome: Denied, Reason: ReasonLevelNotGranted})
			}
		}()
	}
	wg.Wait()
	c.Record(context.Background(), Event{Type: AuthzDenied, Outcome: Denied, Reason: ReasonCommandNotFound})
	want := []Count{
		{AuthzAllowed, Success, "", 800},
		{AuthzDenied, Denied, ReasonCommandNotFound, 1},
		{AuthzDenied, Denied, ReasonLevelNotGranted, 800},
	}
	got := c.Snapshot()
	if len(got) != len(want) {
		t.Fatalf("Snapshot = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Snapshot[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}
