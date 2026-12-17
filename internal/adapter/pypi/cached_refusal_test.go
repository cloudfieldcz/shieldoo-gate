package pypi_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/adaptertest"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/pypi"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// TestPyPIAdapter_RefusedCacheHit_WritesBlockedAudit pins #420 (and #418
// for a NULL reason): every refused cache hit, pre-lock and post-lock,
// writes exactly one BLOCKED audit row.
func TestPyPIAdapter_RefusedCacheHit_WritesBlockedAudit(t *testing.T) {
	const path = "/packages/fl/flagged/flagged-1.0.0.tar.gz"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("artifact bytes"))
	}))
	t.Cleanup(upstream.Close)
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	store, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)
	c := &adaptertest.MissOnceCache{CacheStore: store}
	eng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict: scanner.VerdictMalicious, QuarantineIfVerdict: scanner.VerdictSuspicious,
		MinimumConfidence: 0.7, OnScanError: policy.ScanErrorModeQuarantine,
	}, db)
	a := pypi.NewPyPIAdapter(db, c, scanner.NewEngine(nil, 30*time.Second, 0), eng, config.UpstreamSet{Default: upstream.URL}, config.TagMutabilityConfig{})
	a.SetFilesHost(upstream.URL)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	require.Equal(t, http.StatusOK, w.Code, "first pull caches the artifact")

	adaptertest.RunRefusedCacheHitAudit(t, db, a, path, c, http.StatusForbidden)
}
