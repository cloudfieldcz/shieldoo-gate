package adapter

import (
	"sync"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// ServedUnderOverrideAuditInterval is the shortest gap between two
// SERVED_UNDER_OVERRIDE audit rows that cache hits write for the same
// (artifact, project, override). Cache hits on hot packages and manifests
// would otherwise add one append-only row per build. Fresh-scan serves always
// write their row.
const ServedUnderOverrideAuditInterval = time.Hour

// LicenseBlockedAuditInterval is the shortest gap between two LICENSE_BLOCKED
// audit rows that the cache-hit license gate writes for the same (artifact,
// project). A docker pull probes the manifest with HEAD and then GETs it, and
// both pass the gate; one refused pull should leave one row. Every request is
// still refused — only the duplicate audit row is skipped.
const LicenseBlockedAuditInterval = time.Minute

// BlockedAlertInterval is the shortest gap between two alert dispatches for
// BLOCKED audit rows with the same (artifact, project, reason). Every refused
// request still writes its audit row; only the Slack/webhook/email alert is
// skipped, so CI retries against a quarantined package (npm ci, pip install)
// do not page once per request. In-process, like the audit debouncers: each
// gate replica alerts at most once per key and interval.
const BlockedAlertInterval = 15 * time.Minute

// auditDebounceMaxEntries is the hard cap on the keys one debouncer keeps.
// When the map is full and nothing has expired, the oldest key is evicted, so
// a flood of distinct keys cannot grow memory without bound. An evicted key
// at worst writes one extra audit row later.
const auditDebounceMaxEntries = 10000

// auditKey identifies one debounced audit event. overrideID is 0 for events
// that are not tied to an override (LICENSE_BLOCKED); reason is set only for
// the BLOCKED alert debounce.
type auditKey struct {
	artifactID string
	projectID  int64
	overrideID int64
	reason     string
}

// auditDebouncer lets one event per key through per interval. It is
// in-memory and per process, so each gate replica writes its own row.
type auditDebouncer struct {
	mu         sync.Mutex
	interval   time.Duration
	maxEntries int
	last       map[auditKey]time.Time
	now        func() time.Time
}

func newAuditDebouncer(interval time.Duration) *auditDebouncer {
	return &auditDebouncer{
		interval:   interval,
		maxEntries: auditDebounceMaxEntries,
		last:       make(map[auditKey]time.Time),
		now:        time.Now,
	}
}

// allow reports whether the event for k should be written now, and records
// it when it should.
func (d *auditDebouncer) allow(k auditKey) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	if t, ok := d.last[k]; ok && now.Sub(t) < d.interval {
		return false
	}
	if _, ok := d.last[k]; !ok && len(d.last) >= d.maxEntries {
		d.evict(now)
	}
	d.last[k] = now
	return true
}

// evict drops expired keys and, when none expired, the oldest key, so the
// map stays below maxEntries. O(n) per call, and only when the map is full.
func (d *auditDebouncer) evict(now time.Time) {
	var oldestKey auditKey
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

// forget drops k, so the next event for k is written. Used when the audit
// write failed.
func (d *auditDebouncer) forget(k auditKey) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.last, k)
}

func (d *auditDebouncer) reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.last = make(map[auditKey]time.Time)
}

var (
	servedOverrideAudit  = newAuditDebouncer(ServedUnderOverrideAuditInterval)
	licenseBlockedAudit  = newAuditDebouncer(LicenseBlockedAuditInterval)
	blockedAlertDebounce = newAuditDebouncer(BlockedAlertInterval)
)

// allowAlert reports whether the alert for entry should be dispatched:
// BLOCKED alerts are debounced per (artifact, project, reason) and
// BlockedAlertInterval; every other event always alerts.
func allowAlert(entry model.AuditEntry) bool {
	if entry.EventType != model.EventBlocked {
		return true
	}
	k := auditKey{artifactID: entry.ArtifactID, reason: entry.Reason}
	if entry.ProjectID != nil {
		k.projectID = *entry.ProjectID
	}
	return blockedAlertDebounce.allow(k)
}

// ResetBlockedAlertDebounce clears the BLOCKED alert debounce state. Tests
// call it so state from an earlier test does not suppress an alert.
func ResetBlockedAlertDebounce() {
	blockedAlertDebounce.reset()
}

// ResetServedUnderOverrideDebounce clears the cache-hit audit debounce state.
// Tests call it so state from an earlier test does not suppress a row.
func ResetServedUnderOverrideDebounce() {
	servedOverrideAudit.reset()
}

// ResetLicenseBlockedDebounce clears the cache-hit LICENSE_BLOCKED debounce
// state. Tests call it so state from an earlier test does not suppress a row.
func ResetLicenseBlockedDebounce() {
	licenseBlockedAudit.reset()
}
