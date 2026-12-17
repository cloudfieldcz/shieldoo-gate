// Package adaptertest holds test helpers shared by the protocol adapter test
// packages. It is imported only from _test.go files.
package adaptertest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// MissOnceCache wraps a cache store; after MissNextGet the next Get reports
// cache.ErrNotFound, so a request skips the pre-lock cache hit and reaches
// the post-lock re-check, which then hits.
type MissOnceCache struct {
	cache.CacheStore
	miss atomic.Bool
}

// MissNextGet arms a single Get miss.
func (c *MissOnceCache) MissNextGet() { c.miss.Store(true) }

// Armed reports whether the armed miss has not been consumed yet.
func (c *MissOnceCache) Armed() bool { return c.miss.Load() }

// Get returns cache.ErrNotFound once after MissNextGet, else delegates.
func (c *MissOnceCache) Get(ctx context.Context, artifactID string) (string, error) {
	if c.miss.CompareAndSwap(true, false) {
		return "", cache.ErrNotFound
	}
	return c.CacheStore.Get(ctx, artifactID)
}

// RunRefusedCacheHitAudit checks that every refused cache hit writes exactly
// one BLOCKED audit row (#420), on the pre-lock cache hit and on the
// post-lock re-check: a hard reason and a NULL reason (#418) answer
// blockCode with "quarantined (cached)", a scan-pending row answers 503 with
// "scan pending (cached)" (the adapter's policy engine must use
// on_scan_error: quarantine). The artifact behind path must already be
// cached with a status row; every artifact_status row is rewritten per case.
func RunRefusedCacheHitAudit(t *testing.T, db *config.GateDB, h http.Handler, path string, c *MissOnceCache, blockCode int) {
	t.Helper()
	cases := []struct {
		status string
		reason any
		code   int
		audit  string
	}{
		{"QUARANTINED", "manual quarantine via API", blockCode, adapter.CachedRefusalQuarantined},
		{"QUARANTINED", nil, blockCode, adapter.CachedRefusalQuarantined},
		{"PENDING_SCAN", model.ScanUnavailableReason, http.StatusServiceUnavailable, adapter.CachedRefusalScanPending},
	}
	count := func(reason string) (all, withReason int) {
		require.NoError(t, db.Get(&all, `SELECT COUNT(*) FROM audit_log WHERE event_type = ?`, string(model.EventBlocked)))
		require.NoError(t, db.Get(&withReason, `SELECT COUNT(*) FROM audit_log WHERE event_type = ? AND reason = ?`,
			string(model.EventBlocked), reason))
		return all, withReason
	}
	for _, tc := range cases {
		_, err := db.Exec(`UPDATE artifact_status SET status = ?, quarantine_reason = ?`, tc.status, tc.reason)
		require.NoError(t, err)
		for _, postLock := range []bool{false, true} {
			if postLock {
				c.MissNextGet()
			}
			all0, r0 := count(tc.audit)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			msg := []any{"%s/%v post-lock=%v", tc.status, tc.reason, postLock}
			assert.Equal(t, tc.code, w.Code, msg...)
			assert.False(t, c.Armed(), "the armed miss was consumed")
			all1, r1 := count(tc.audit)
			assert.Equal(t, 1, all1-all0, msg...)
			assert.Equal(t, 1, r1-r0, msg...)
		}
	}
}
