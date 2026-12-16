package adapter

import (
	"sync"
	"time"
)

// ServedUnderOverrideAuditInterval is the shortest gap between two
// SERVED_UNDER_OVERRIDE audit rows that cache hits write for the same
// (artifact, project, override). Cache hits on hot packages and manifests
// would otherwise add one append-only row per build. Fresh-scan serves always
// write their row.
const ServedUnderOverrideAuditInterval = time.Hour

// servedOverrideKey identifies one override serving one artifact to one project.
type servedOverrideKey struct {
	artifactID string
	projectID  int64
	overrideID int64
}

// auditDebouncer lets one event per key through per interval. It is
// in-memory and per process, so each gate replica writes its own row.
type auditDebouncer struct {
	mu         sync.Mutex
	interval   time.Duration
	maxEntries int
	last       map[servedOverrideKey]time.Time
	now        func() time.Time
}

func newAuditDebouncer(interval time.Duration) *auditDebouncer {
	return &auditDebouncer{
		interval:   interval,
		maxEntries: 10000,
		last:       make(map[servedOverrideKey]time.Time),
		now:        time.Now,
	}
}

// allow reports whether the event for k should be written now, and records
// it when it should.
func (d *auditDebouncer) allow(k servedOverrideKey) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	if t, ok := d.last[k]; ok && now.Sub(t) < d.interval {
		return false
	}
	if len(d.last) >= d.maxEntries {
		for key, t := range d.last {
			if now.Sub(t) >= d.interval {
				delete(d.last, key)
			}
		}
	}
	d.last[k] = now
	return true
}

// forget drops k, so the next event for k is written. Used when the audit
// write failed.
func (d *auditDebouncer) forget(k servedOverrideKey) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.last, k)
}

func (d *auditDebouncer) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.last = make(map[servedOverrideKey]time.Time)
}

var servedOverrideAudit = newAuditDebouncer(ServedUnderOverrideAuditInterval)

// ResetServedUnderOverrideDebounce clears the cache-hit audit debounce state.
// Tests call it so state from an earlier test does not suppress a row.
func ResetServedUnderOverrideDebounce() {
	servedOverrideAudit.reset()
}
