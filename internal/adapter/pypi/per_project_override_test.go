package pypi_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/pypi"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// #384: a package override in project A must not leak to project B, and a
// block in B must not take access away from A. Same scenario as the docker
// test in internal/adapter/docker/per_project_override_test.go.
type twoProjectPyPI struct {
	adapter *pypi.PyPIAdapter
	db      *config.GateDB
	projA   *project.Project
	projB   *project.Project
}

const flaggedPath = "/packages/fl/flagged/flagged-1.0.0.tar.gz"

func setupTwoProjectPyPI(t *testing.T) *twoProjectPyPI {
	t.Helper()
	malicious := &pypiTestScanner{
		name:       "flagger",
		ecosystems: []scanner.Ecosystem{scanner.EcosystemPyPI},
		scanFn: func(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{ScannerID: "flagger", Verdict: scanner.VerdictMalicious, Confidence: 1.0}, nil
		},
	}
	scanEngine := scanner.NewEngine([]scanner.Scanner{malicious}, 30*time.Second, 0)

	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
		MinimumConfidence:   0.7,
	}, db)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("flagged sdist bytes"))
	}))
	t.Cleanup(upstream.Close)

	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)
	a := pypi.NewPyPIAdapter(db, cacheStore, scanEngine, policyEngine,
		config.UpstreamSet{Default: upstream.URL}, config.TagMutabilityConfig{})
	a.SetFilesHost(upstream.URL)

	now := time.Now().UTC()
	mk := func(label string) *project.Project {
		res, err := db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
			VALUES (?, '', '', ?, 'test', 1)`, label, now)
		require.NoError(t, err)
		id, _ := res.LastInsertId()
		return &project.Project{ID: id, Label: label}
	}
	f := &twoProjectPyPI{adapter: a, db: db, projA: mk("team-a"), projB: mk("team-b")}
	_, err = db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('pypi', 'flagged', '', 'package', 'allow', ?, 'accepted risk', 'test', ?, FALSE)`, f.projA.ID, now)
	require.NoError(t, err)
	return f
}

func (f *twoProjectPyPI) get(t *testing.T, p *project.Project) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, flaggedPath, nil)
	req = req.WithContext(project.WithContext(req.Context(), p))
	w := httptest.NewRecorder()
	f.adapter.ServeHTTP(w, req)
	return w.Code
}

func TestPyPIAdapter_PerProjectOverride_AThenB_BBlockedAKeepsAccess(t *testing.T) {
	f := setupTwoProjectPyPI(t)
	assert.Equal(t, http.StatusOK, f.get(t, f.projA))
	assert.Equal(t, http.StatusForbidden, f.get(t, f.projB), "A's override must not leak to B")
	assert.Equal(t, http.StatusOK, f.get(t, f.projA))
	assert.Equal(t, http.StatusForbidden, f.get(t, nil), "no project matches no override")
}

func TestPyPIAdapter_PerProjectOverride_BThenA_AKeepsAccess(t *testing.T) {
	f := setupTwoProjectPyPI(t)
	assert.Equal(t, http.StatusForbidden, f.get(t, f.projB))
	assert.Equal(t, http.StatusOK, f.get(t, f.projA))
	assert.Equal(t, http.StatusForbidden, f.get(t, f.projB), "A's pull must not unblock B")
	assert.Equal(t, http.StatusOK, f.get(t, f.projA))
}
