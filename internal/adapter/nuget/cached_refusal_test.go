package nuget_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/adaptertest"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/nuget"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

const refusalNupkg = "/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg"

// TestNuGetAdapter_RefusedCacheHit_WritesBlockedAudit pins #420 (and #418 for
// a NULL reason): every refused nupkg cache hit, pre-lock and post-lock,
// writes exactly one BLOCKED audit row.
func TestNuGetAdapter_RefusedCacheHit_WritesBlockedAudit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("fake nupkg content"))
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
	a := nuget.NewNuGetAdapter(db, c, scanner.NewEngine(nil, 30*time.Second, 0), eng,
		config.UpstreamSet{Default: upstream.URL}, config.TagMutabilityConfig{})

	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, refusalNupkg, nil))
	require.Equal(t, http.StatusOK, w.Code, "first pull caches the nupkg")

	adaptertest.RunRefusedCacheHitAudit(t, db, a, refusalNupkg, c, http.StatusForbidden)

	// The NuGet routes are GET only: HEAD never reaches the cache.
	w = httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodHead, refusalNupkg, nil))
	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
}
