package security

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/htcondor/cedar/audit"
)

// KeyInfo represents a cryptographic key with metadata
type KeyInfo struct {
	Data     []byte
	Protocol string // "AESGCM", "BLOWFISH", "3DES", etc.
}

// SessionEntry represents a cached security session. One entry is shared by every
// connection that resumes the session, so its mutable fields (leaseExpiration,
// lastPeerVersion, inherited) are guarded by mu; the rest are immutable after
// construction. A concurrent collector/CCB resuming one session from many
// connections would otherwise race on these (caught by TestConcurrentServerHandshakes).
type SessionEntry struct {
	mu      sync.Mutex
	id      string
	addr    string // Remote address this session is for (empty for incoming sessions)
	keyInfo *KeyInfo
	policy  *classad.ClassAd
	// A session ends at expiration, from its duration, or at
	// leaseExpiration, which each use renews, whichever is first, as
	// HTCondor's KeyCacheEntry does. Zero means no such limit.
	expiration      time.Time
	leaseExpiration time.Time // guarded by mu
	lease           time.Duration
	lastPeerVersion string // guarded by mu
	tag             string // Security context tag
	createdAt       time.Time
	inherited       bool // guarded by mu; true for sessions imported from the parent daemon
	negotiated      bool // set before the entry is cached; see Negotiated
}

// NewSessionEntry creates a new session cache entry
func NewSessionEntry(id, addr string, keyInfo *KeyInfo, policy *classad.ClassAd, expiration time.Time, lease time.Duration, tag string) *SessionEntry {
	now := time.Now()
	e := &SessionEntry{
		id:         id,
		addr:       addr,
		keyInfo:    keyInfo,
		policy:     policy,
		expiration: expiration,
		lease:      lease,
		tag:        tag,
		createdAt:  now,
	}
	if lease > 0 {
		e.leaseExpiration = now.Add(lease)
	}
	return e
}

// ID returns the session ID
func (s *SessionEntry) ID() string {
	return s.id
}

// Addr returns the remote address
func (s *SessionEntry) Addr() string {
	return s.addr
}

// KeyInfo returns the session key
func (s *SessionEntry) KeyInfo() *KeyInfo {
	return s.keyInfo
}

// Policy returns the security policy
func (s *SessionEntry) Policy() *classad.ClassAd {
	return s.policy
}

// Expiration returns when the session's duration ends, zero for never. Its
// lease can end it sooner.
func (s *SessionEntry) Expiration() time.Time {
	return s.expiration
}

// Lease returns the lease duration
func (s *SessionEntry) Lease() time.Duration {
	return s.lease
}

// Tag returns the security context tag
func (s *SessionEntry) Tag() string {
	return s.tag
}

// LastPeerVersion returns the last known peer version
func (s *SessionEntry) LastPeerVersion() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastPeerVersion
}

// SetLastPeerVersion sets the last peer version
func (s *SessionEntry) SetLastPeerVersion(version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastPeerVersion = version
}

// IsInherited reports whether this session was imported from the parent daemon
// (via CONDOR_PRIVATE_INHERIT). Inherited sessions are re-imported from the
// environment on every start and must not be persisted to disk.
func (s *SessionEntry) IsInherited() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inherited
}

// Negotiated reports whether a full handshake in this process, as client or
// server, created the session, so a new handshake can replace it. Sessions
// from a claim id, a parent process, minting or a persisted cache cannot be
// replaced that way.
func (s *SessionEntry) Negotiated() bool {
	return s.negotiated
}

// SetInherited marks this session as imported from the parent daemon.
func (s *SessionEntry) SetInherited(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inherited = v
}

// IsExpired checks if the session has expired
func (s *SessionEntry) IsExpired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !s.expiration.IsZero() && now.After(s.expiration) {
		return true
	}
	return !s.leaseExpiration.IsZero() && now.After(s.leaseExpiration)
}

// RenewLease renews the session lease. It never extends the session past
// Expiration.
func (s *SessionEntry) RenewLease() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lease > 0 {
		s.leaseExpiration = time.Now().Add(s.lease)
	}
}

// SessionCache manages cached security sessions
type SessionCache struct {
	mu         sync.RWMutex
	sessions   map[string]*SessionEntry
	commandMap map[string]string // Maps {tag,addr,<cmd>} to session ID
	lastSweep  time.Time         // when expired entries were last dropped
	audit      audit.Hook        // see SetAudit
	// pending are sessions inherited before a hook was set; SetAudit
	// reports them. Inheritance happens once, when the global cache is
	// first used, which is before any program can set a hook on it.
	pending []*SessionEntry
}

// SetAudit makes the cache report sessions entering it without a handshake
// (audit.SessionImported) and leaving it (audit.SessionEnded). Sessions a
// handshake creates or resumes are reported by the handshake (see
// SecurityConfig.Audit). The hook is called after the cache's lock is
// released, on whichever goroutine changed the cache. Sessions inherited from
// a parent process before it is set are reported when it is; other sessions
// already in the cache are reported only when they end. nil turns reporting
// off.
func (c *SessionCache) SetAudit(h audit.Hook) {
	c.mu.Lock()
	c.audit = h
	var pending []*SessionEntry
	if h != nil {
		pending, c.pending = c.pending, nil
	}
	c.mu.Unlock()
	for _, entry := range pending {
		audit.Emit(context.Background(), h, sessionAuditEvent(audit.SessionImported, audit.ReasonInherited, entry))
	}
}

// sessionAuditEvent describes entry for the audit trail.
func sessionAuditEvent(typ audit.Type, reason audit.Reason, entry *SessionEntry) audit.Event {
	e := audit.Event{
		Type:        typ,
		Outcome:     audit.Success,
		Reason:      reason,
		SessionID:   entry.ID(),
		SessionPeer: entry.Addr(),
		Expires:     entry.Expiration(),
		Lease:       entry.Lease(),
	}
	if p := entry.Policy(); p != nil {
		e.AuthMethod, _ = p.EvaluateAttrString("AuthMethods")
		e.CryptoMethod, _ = p.EvaluateAttrString("CryptoMethods")
		e.Authenticated, _ = p.EvaluateAttrBool("Authenticated")
		if e.Authenticated {
			e.User, _ = p.EvaluateAttrString("User")
		}
		if limits, ok := p.EvaluateAttrString(AttrLimitAuthorization); ok {
			e.Limits = parseLimitAuthorization(limits)
		}
	}
	return e
}

// reportEnded reports entries that left the cache. Call it without c.mu held.
func reportEnded(h audit.Hook, reason audit.Reason, entries []*SessionEntry) {
	if h == nil {
		return
	}
	for _, entry := range entries {
		audit.Emit(context.Background(), h, sessionAuditEvent(audit.SessionEnded, reason, entry))
	}
}

// reportImported reports a session that entered the cache without a
// handshake.
func (c *SessionCache) reportImported(reason audit.Reason, entry *SessionEntry) {
	c.mu.Lock()
	h := c.audit
	if h == nil && reason == audit.ReasonInherited {
		c.pending = append(c.pending, entry)
	}
	c.mu.Unlock()
	if h != nil {
		audit.Emit(context.Background(), h, sessionAuditEvent(audit.SessionImported, reason, entry))
	}
}

// replacedLocked returns the entry storing entry under its id displaces, if
// it is a different session. The caller holds c.mu.
func (c *SessionCache) replacedLocked(entry *SessionEntry) *SessionEntry {
	if old, ok := c.sessions[entry.id]; ok && old != entry {
		return old
	}
	return nil
}

// reportReplaced reports old, displaced by another session under its id: as
// expired if it had, else as replaced. Call it without c.mu held.
func reportReplaced(h audit.Hook, old *SessionEntry) {
	if h == nil || old == nil {
		return
	}
	reason := audit.ReasonReplaced
	if old.IsExpired() {
		reason = audit.ReasonExpired
	}
	reportEnded(h, reason, []*SessionEntry{old})
}

// sessionSweepInterval bounds how often storing a session sweeps expired ones.
// Entries last an hour by default, so sweeping on every store would be pure
// overhead; sweeping never let the map grow for the life of the process.
const sessionSweepInterval = time.Minute

// NewSessionCache creates a new session cache
func NewSessionCache() *SessionCache {
	return &SessionCache{
		sessions:   make(map[string]*SessionEntry),
		commandMap: make(map[string]string),
		// Start the clock now, so a fresh cache behaves as a plain map for the
		// first interval: Store stays a plain insert and InvalidateExpired is
		// the only sweeper until then.
		lastSweep: time.Now(),
	}
}

// Store adds or updates a session in the cache
func (c *SessionCache) Store(entry *SessionEntry) {
	c.mu.Lock()
	replaced := c.replacedLocked(entry)
	c.sessions[entry.id] = entry
	ended := c.sweepExpiredLocked()
	h := c.audit
	c.mu.Unlock()
	reportReplaced(h, replaced)
	reportEnded(h, audit.ReasonExpired, ended)
}

// sweepExpiredLocked drops expired entries, at most once per
// sessionSweepInterval. The caller holds c.mu.
//
// Storing is the growth path, so it is also where the sweep belongs: a server
// mints a fresh id for every handshake and stores it with a one-hour duration,
// and a peer that never resumes leaves an entry unreachable by id. Nothing
// else collects those -- Invalidate is reached only on a client-side
// resumption failure, and LookupNonExpired drops just the one id it was asked
// for -- so the map grew for the life of the process.
func (c *SessionCache) sweepExpiredLocked() []*SessionEntry {
	now := time.Now()
	if !c.lastSweep.IsZero() && now.Sub(c.lastSweep) < sessionSweepInterval {
		return nil
	}
	c.lastSweep = now
	return c.invalidateExpiredLocked()
}

// storeNew adds entry unless an unexpired session already holds its id, in
// which case the cache is left unchanged and the existing entry is returned
// with false. Use it wherever the id was chosen by a peer, so a peer cannot
// replace another session by naming its id. HTCondor's session cache behaves
// the same way (KeyCache::emplace).
func (c *SessionCache) storeNew(entry *SessionEntry) (*SessionEntry, bool) {
	c.mu.Lock()
	if old, ok := c.sessions[entry.id]; ok && !old.IsExpired() {
		c.mu.Unlock()
		return old, false
	}
	replaced := c.replacedLocked(entry)
	c.sessions[entry.id] = entry
	h := c.audit
	c.mu.Unlock()
	reportReplaced(h, replaced)
	return entry, true
}

// sameSessionKey reports whether two entries hold the same session key, i.e.
// are the same session (for example both ends of a connection this process
// made to itself). Only a holder of the key can produce a match.
func sameSessionKey(a, b *SessionEntry) bool {
	ak, bk := a.KeyInfo(), b.KeyInfo()
	return ak != nil && bk != nil && len(ak.Data) > 0 &&
		subtle.ConstantTimeCompare(ak.Data, bk.Data) == 1
}

// Snapshot returns a copy of the current session entries. The returned slice is
// independent of the cache's internal map (callers may iterate it without
// holding the lock), though the *SessionEntry pointers are shared. It is used by
// persistence layers to enumerate sessions; callers typically skip expired and
// inherited entries (see IsExpired / IsInherited).
func (c *SessionCache) Snapshot() []*SessionEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]*SessionEntry, 0, len(c.sessions))
	for _, e := range c.sessions {
		out = append(out, e)
	}
	return out
}

// Lookup retrieves a session by ID
func (c *SessionCache) Lookup(id string) (*SessionEntry, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, ok := c.sessions[id]
	if !ok {
		return nil, false
	}

	// Check if expired
	if entry.IsExpired() {
		return nil, false
	}

	return entry, true
}

// LookupNonExpired retrieves a non-expired session by ID
func (c *SessionCache) LookupNonExpired(id string) (*SessionEntry, bool) {
	c.mu.Lock()
	entry, ok := c.sessions[id]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}

	// Check if expired
	if entry.IsExpired() {
		// Remove expired session
		delete(c.sessions, id)
		h := c.audit
		c.mu.Unlock()
		reportEnded(h, audit.ReasonExpired, []*SessionEntry{entry})
		return nil, false
	}

	c.mu.Unlock()
	return entry, true
}

// LookupByCommand finds a session for a specific command to an address
func (c *SessionCache) LookupByCommand(tag, addr, command string) (*SessionEntry, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var key string
	if tag != "" {
		key = fmt.Sprintf("{%s,%s,<%s>}", tag, addr, command)
	} else {
		key = fmt.Sprintf("{%s,<%s>}", addr, command)
	}

	sessionID, ok := c.commandMap[key]
	if !ok {
		return nil, false
	}

	entry, ok := c.sessions[sessionID]
	if !ok {
		return nil, false
	}

	if entry.IsExpired() {
		return nil, false
	}

	return entry, true
}

// MapCommand maps a command to a session ID
func (c *SessionCache) MapCommand(tag, addr, command, sessionID string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var key string
	if tag != "" {
		key = fmt.Sprintf("{%s,%s,<%s>}", tag, addr, command)
	} else {
		key = fmt.Sprintf("{%s,<%s>}", addr, command)
	}

	c.commandMap[key] = sessionID
}

// Invalidate removes a session from the cache
func (c *SessionCache) Invalidate(id string) bool {
	return c.invalidate(id, audit.ReasonInvalidated)
}

// invalidate removes a session from the cache, reporting its end for reason.
func (c *SessionCache) invalidate(id string, reason audit.Reason) bool {
	c.mu.Lock()
	entry, ok := c.sessions[id]
	if !ok {
		c.mu.Unlock()
		return false
	}

	delete(c.sessions, id)

	// Remove all command mappings to this session
	for key, sessID := range c.commandMap {
		if sessID == id {
			delete(c.commandMap, key)
		}
	}
	h := c.audit
	c.mu.Unlock()

	reportEnded(h, reason, []*SessionEntry{entry})
	return true
}

// InvalidateExpired removes all expired sessions from the cache
func (c *SessionCache) InvalidateExpired() int {
	c.mu.Lock()
	ended := c.invalidateExpiredLocked()
	h := c.audit
	c.mu.Unlock()
	reportEnded(h, audit.ReasonExpired, ended)
	return len(ended)
}

// invalidateExpiredLocked is InvalidateExpired with c.mu already held. It
// returns the entries it removed.
func (c *SessionCache) invalidateExpiredLocked() []*SessionEntry {
	var ended []*SessionEntry

	for id, entry := range c.sessions {
		// IsExpired reads the lease's expiration under the entry's own lock;
		// reading it directly here would race RenewLease, which writes it.
		if entry.IsExpired() {
			delete(c.sessions, id)
			ended = append(ended, entry)
		}
	}

	// Clean up command mappings for deleted sessions
	for key, sessID := range c.commandMap {
		if _, ok := c.sessions[sessID]; !ok {
			delete(c.commandMap, key)
		}
	}

	return ended
}

// Clear removes all sessions from the cache
func (c *SessionCache) Clear() {
	c.mu.Lock()
	var ended []*SessionEntry
	if c.audit != nil {
		for _, entry := range c.sessions {
			ended = append(ended, entry)
		}
	}
	c.sessions = make(map[string]*SessionEntry)
	c.commandMap = make(map[string]string)
	h := c.audit
	c.mu.Unlock()
	reportEnded(h, audit.ReasonCleared, ended)
}

// DebugDump returns a human-readable snapshot of the session cache for troubleshooting.
func (c *SessionCache) DebugDump() string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var b strings.Builder
	b.WriteString("sessions:\n")
	for id, entry := range c.sessions {
		exp := "never"
		if !entry.expiration.IsZero() {
			exp = entry.expiration.Format(time.RFC3339Nano)
		}
		entry.mu.Lock()
		leaseExp := "none"
		if !entry.leaseExpiration.IsZero() {
			leaseExp = entry.leaseExpiration.Format(time.RFC3339Nano)
		}
		entry.mu.Unlock()
		fmt.Fprintf(&b, "- id=%s addr=%s tag=%s lease=%s exp=%s lease_exp=%s\n", id, entry.addr, entry.tag, entry.lease, exp, leaseExp)
	}

	b.WriteString("command_map:\n")
	for key, sid := range c.commandMap {
		fmt.Fprintf(&b, "- %s -> %s\n", key, sid)
	}

	return b.String()
}

// Size returns the number of sessions in the cache
func (c *SessionCache) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.sessions)
}

// GenerateSessionID generates a unique session ID.
// Format: hostname:pid:timestamp:counter:random
//
// Hostname and pid do not tell processes apart: containers in one pod share a
// hostname and each can run as PID 1. The random part keeps two such
// processes that mint an id in the same second with the same counter from
// minting the same id.
func GenerateSessionID(counter int) string {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}

	pid := os.Getpid()
	timestamp := time.Now().Unix()

	var nonce [8]byte
	_, _ = rand.Read(nonce[:]) // crypto/rand.Read does not fail

	return fmt.Sprintf("%s:%d:%d:%d:%x", hostname, pid, timestamp, counter, nonce)
}
