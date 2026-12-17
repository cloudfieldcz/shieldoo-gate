package auth

import (
	"sync"
	"time"
)

// DisabledProjectAuditInterval is the shortest gap between two
// PROJECT_DISABLED audit rows for the same (project, identity) on one gate
// replica. A single `npm install` against a disabled project sends hundreds
// of requests; every one is refused, only the duplicate audit row is skipped.
const DisabledProjectAuditInterval = time.Minute

// disabledAuditMaxEntries caps the keys kept in memory; when full, expired
// keys go first, then the oldest one (an evicted key at worst writes one
// extra row).
const disabledAuditMaxEntries = 10000

type disabledAuditKey struct {
	projectID int64
	identity  string // PAT SHA-256 hash or "global-token"; never logged
}

// disabledAuditDebouncer lets one PROJECT_DISABLED row per key through per
// interval. In memory, per process.
type disabledAuditDebouncer struct {
	mu         sync.Mutex
	interval   time.Duration
	maxEntries int
	last       map[disabledAuditKey]time.Time
	now        func() time.Time
}

func newDisabledAuditDebouncer(interval time.Duration) *disabledAuditDebouncer {
	return &disabledAuditDebouncer{
		interval:   interval,
		maxEntries: disabledAuditMaxEntries,
		last:       make(map[disabledAuditKey]time.Time),
		now:        time.Now,
	}
}

// allow reports whether the row for k should be written now and records it.
func (d *disabledAuditDebouncer) allow(k disabledAuditKey) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	t, seen := d.last[k]
	if seen && now.Sub(t) < d.interval {
		return false
	}
	if !seen && len(d.last) >= d.maxEntries {
		d.evict(now)
	}
	d.last[k] = now
	return true
}

func (d *disabledAuditDebouncer) evict(now time.Time) {
	var oldestKey disabledAuditKey
	var oldest time.Time
	found := false
	for key, t := range d.last {
		if now.Sub(t) >= d.interval {
			delete(d.last, key)
			continue
		}
		if !found || t.Before(oldest) {
			oldestKey, oldest, found = key, t, true
		}
	}
	if len(d.last) >= d.maxEntries && found {
		delete(d.last, oldestKey)
	}
}

// forget drops k so the next refusal is audited (used when the write failed).
func (d *disabledAuditDebouncer) forget(k disabledAuditKey) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.last, k)
}
