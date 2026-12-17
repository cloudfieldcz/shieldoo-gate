package npm_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/npm"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

const (
	refusalTarball = "/lodash/-/lodash-4.17.21.tgz"
	refusalID      = "npm:lodash:4.17.21"
)

func setupRefusalNPM(t *testing.T) (*npm.NPMAdapter, *config.GateDB) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("fake npm tarball"))
	}))
	t.Cleanup(upstream.Close)
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)
	eng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict: scanner.VerdictMalicious, QuarantineIfVerdict: scanner.VerdictSuspicious,
		MinimumConfidence: 0.7, OnScanError: policy.ScanErrorModeQuarantine,
	}, db)
	a := npm.NewNPMAdapter(db, cacheStore, scanner.NewEngine(nil, 30*time.Second, 0), eng,
		config.UpstreamSet{Default: upstream.URL}, config.TagMutabilityConfig{})
	return a, db
}

func blockedReasons(t *testing.T, db *config.GateDB, id string) map[string]int {
	t.Helper()
	rows, err := db.Query(`SELECT reason FROM audit_log WHERE event_type = ? AND artifact_id = ?`, string(model.EventBlocked), id)
	require.NoError(t, err)
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var r string
		require.NoError(t, rows.Scan(&r))
		out[r]++
	}
	require.NoError(t, rows.Err())
	return out
}

// TestNPMAdapter_RefusedCacheHit_WritesBlockedAudit pins #420 (and #418 for
// a NULL reason): every refused tarball cache hit writes the BLOCKED audit
// row the other adapters write.
func TestNPMAdapter_RefusedCacheHit_WritesBlockedAudit(t *testing.T) {
	a, db := setupRefusalNPM(t)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, refusalTarball, nil))
	require.Equal(t, http.StatusOK, w.Code, "first pull caches the tarball")

	cases := []struct {
		status string
		reason any
		code   int
		audit  string
	}{
		{"QUARANTINED", "manual quarantine via API", http.StatusForbidden, adapter.CachedRefusalQuarantined},
		{"QUARANTINED", nil, http.StatusForbidden, adapter.CachedRefusalQuarantined},
		{"PENDING_SCAN", model.ScanUnavailableReason, http.StatusServiceUnavailable, adapter.CachedRefusalScanPending},
	}
	want := map[string]int{}
	for _, c := range cases {
		_, err := db.Exec(`UPDATE artifact_status SET status = ?, quarantine_reason = ? WHERE artifact_id = ?`, c.status, c.reason, refusalID)
		require.NoError(t, err)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, refusalTarball, nil))
		assert.Equal(t, c.code, w.Code, "%s/%v", c.status, c.reason)
		want[c.audit]++
		// The npm routes are GET only: HEAD never reaches the cache.
		w = httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(http.MethodHead, refusalTarball, nil))
		assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
	}
	assert.Equal(t, want, blockedReasons(t, db, refusalID))
}
