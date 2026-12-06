package audit

import (
	"context"
	"sort"
	"sync"
	"sync/atomic"
)

// Counter is a Hook that only counts events, by type, outcome and reason. It
// records nothing else, so it is cheap enough to run on a busy daemon to learn
// how many events of each kind a full recorder would have to keep.
type Counter struct {
	m sync.Map // countKey -> *atomic.Uint64
}

type countKey struct {
	Type    Type
	Outcome Outcome
	Reason  Reason
}

// Count is one row of a Counter's snapshot.
type Count struct {
	Type    Type
	Outcome Outcome
	Reason  Reason
	N       uint64
}

// Record counts e. Its signature is a Hook's.
func (c *Counter) Record(_ context.Context, e Event) {
	k := countKey{e.Type, e.Outcome, e.Reason}
	v, ok := c.m.Load(k)
	if !ok {
		v, _ = c.m.LoadOrStore(k, new(atomic.Uint64))
	}
	v.(*atomic.Uint64).Add(1)
}

// Snapshot returns the counts so far, sorted by type, outcome and reason.
func (c *Counter) Snapshot() []Count {
	var out []Count
	c.m.Range(func(k, v any) bool {
		key := k.(countKey)
		out = append(out, Count{Type: key.Type, Outcome: key.Outcome, Reason: key.Reason, N: v.(*atomic.Uint64).Load()})
		return true
	})
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		if a.Outcome != b.Outcome {
			return a.Outcome < b.Outcome
		}
		return a.Reason < b.Reason
	})
	return out
}
