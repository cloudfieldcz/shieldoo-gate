package docker_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/docker"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// twoProjectDocker is the #383 / #384 fixture: a real in-memory OCI registry
// as upstream, a scanner that flags every image as MALICIOUS, and two projects.
// Project A holds an ALLOW override for the image, project B does not.
type twoProjectDocker struct {
	adapter  *docker.DockerAdapter
	db       *config.GateDB
	projectA *project.Project
	projectB *project.Project
	artifact string
}

func setupTwoProjectDocker(t *testing.T) *twoProjectDocker {
	return setupTwoProjectDockerWith(t, scanner.VerdictMalicious, policy.OverrideKindAllow)
}

func setupTwoProjectDockerWith(t *testing.T, verdict scanner.Verdict, kindA string) *twoProjectDocker {
	t.Helper()
	adapter.ResetServedUnderOverrideDebounce()

	reg := httptest.NewServer(registry.New())
	t.Cleanup(reg.Close)
	host := strings.TrimPrefix(reg.URL, "http://")
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	require.NoError(t, crane.Push(img, host+"/library/flagged:1.0"))

	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)

	malicious := &dockerTestScanner{
		name:       "flagger",
		ecosystems: []scanner.Ecosystem{scanner.EcosystemDocker},
		scanFn: func(_ context.Context, a scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{ScannerID: "flagger", Verdict: verdict, Confidence: 1.0}, nil
		},
	}
	scanEngine := scanner.NewEngine([]scanner.Scanner{malicious}, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
		MinimumConfidence:   0.7,
	}, db)
	a := docker.NewDockerAdapter(db, cacheStore, cacheStore, scanEngine, policyEngine,
		config.DockerUpstreamConfig{DefaultRegistry: reg.URL})

	now := time.Now().UTC()
	mkProject := func(label string) *project.Project {
		res, err := db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
			VALUES (?, '', '', ?, 'test', 1)`, label, now)
		require.NoError(t, err)
		id, _ := res.LastInsertId()
		return &project.Project{ID: id, Label: label}
	}
	f := &twoProjectDocker{
		adapter:  a,
		db:       db,
		projectA: mkProject("team-a"),
		projectB: mkProject("team-b"),
	}
	safeName := docker.MakeSafeName("docker.io", "library/flagged")
	f.artifact = "docker:" + safeName + ":1.0"
	_, err = db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('docker', ?, '', 'package', ?, ?, 'test override', 'test', ?, FALSE)`,
		safeName, kindA, f.projectA.ID, now)
	require.NoError(t, err)
	return f
}

func (f *twoProjectDocker) do(t *testing.T, method string, p *project.Project) int {
	t.Helper()
	req := httptest.NewRequest(method, "/v2/library/flagged/manifests/1.0", nil)
	req = req.WithContext(project.WithContext(req.Context(), p))
	w := httptest.NewRecorder()
	f.adapter.ServeHTTP(w, req)
	return w.Code
}

func (f *twoProjectDocker) status(t *testing.T) model.Status {
	t.Helper()
	var s string
	require.NoError(t, f.db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = ?`, f.artifact).Scan(&s))
	return model.Status(s)
}

// TestDockerAdapter_PerProjectOverride_AThenB_BBlockedAKeepsAccess pins that
// A's override does not leak to B through a cached CLEAN status, and that B's
// block does not take access away from A.
func TestDockerAdapter_PerProjectOverride_AThenB_BBlockedAKeepsAccess(t *testing.T) {
	f := setupTwoProjectDocker(t)

	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projectA), "A holds an override")
	assert.Equal(t, model.StatusQuarantined, f.status(t), "A's override must not write CLEAN into the shared status")
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projectB), "B has no override")
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodHead, f.projectA), "A HEAD after B was blocked")
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projectA), "A GET after B was blocked")
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodHead, f.projectB))
}

// TestDockerAdapter_PerProjectOverride_BThenA_AKeepsAccess reproduces #383:
// B's block writes QUARANTINED, and the docker client's HEAD probe from A then
// failed on the shared status without consulting A's override.
func TestDockerAdapter_PerProjectOverride_BThenA_AKeepsAccess(t *testing.T) {
	f := setupTwoProjectDocker(t)

	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projectB))
	assert.Equal(t, model.StatusQuarantined, f.status(t))
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodHead, f.projectA), "#383: A's HEAD must pass despite B's block")
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projectA))
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projectB), "A's pull must not unblock B")
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projectA))
}

// TestDockerAdapter_PerProjectOverride_NoProject_Blocked pins that a request
// without a project matches no override.
func TestDockerAdapter_PerProjectOverride_NoProject_Blocked(t *testing.T) {
	f := setupTwoProjectDocker(t)
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, nil))
}

// TestDockerAdapter_PerProjectOverride_HardQuarantine_BlocksAllProjects pins
// security invariant 1: an override never lifts a hard quarantine.
func TestDockerAdapter_PerProjectOverride_HardQuarantine_BlocksAllProjects(t *testing.T) {
	f := setupTwoProjectDocker(t)

	require.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projectA))
	_, err := f.db.Exec(`UPDATE artifact_status SET status = 'QUARANTINED', quarantine_reason = ? WHERE artifact_id = ?`,
		model.HardQuarantinePrefixManual, f.artifact)
	require.NoError(t, err)

	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodHead, f.projectA))
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projectA))
}

// TestDockerAdapter_PerProjectDeny_BPullDoesNotUnblockA pins the deny side:
// B caches a clean image, and A's deny still blocks both HEAD and GET.
func TestDockerAdapter_PerProjectDeny_BPullDoesNotUnblockA(t *testing.T) {
	f := setupTwoProjectDockerWith(t, scanner.VerdictClean, policy.OverrideKindDeny)

	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projectA))
	assert.Equal(t, model.StatusClean, f.status(t), "A's deny must not write QUARANTINED into the shared status")
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projectB))
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodHead, f.projectA), "HEAD must honor A's deny on a cache hit")
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projectA))
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodHead, f.projectB))
}

// TestDockerAdapter_CachedScanPending_Returns503WithRetryAfter pins #395: a
// cached manifest whose shared row waits for a required scanner answers 503 +
// Retry-After on HEAD and GET for a project without an ALLOW override, so
// clients can tell a scanner outage from a block. The override owner is still
// served.
func TestDockerAdapter_CachedScanPending_Returns503WithRetryAfter(t *testing.T) {
	f := setupTwoProjectDockerWith(t, scanner.VerdictClean, policy.OverrideKindAllow)
	require.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projectA))
	_, err := f.db.Exec(`UPDATE artifact_status SET status = ?, quarantine_reason = ? WHERE artifact_id = ?`,
		string(model.StatusPendingScan), model.ScanUnavailableReason, f.artifact)
	require.NoError(t, err)

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "/v2/library/flagged/manifests/1.0", nil)
		req = req.WithContext(project.WithContext(req.Context(), f.projectB))
		w := httptest.NewRecorder()
		f.adapter.ServeHTTP(w, req)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code, method)
		assert.NotEmpty(t, w.Header().Get("Retry-After"), method)
	}
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projectA), "the ALLOW override owner is served")
}

// TestDockerAdapter_CachedScanPending_DenyReturns403 pins that a project DENY
// override on a scan-pending manifest answers 403 on HEAD and GET, not 503.
func TestDockerAdapter_CachedScanPending_DenyReturns403(t *testing.T) {
	f := setupTwoProjectDockerWith(t, scanner.VerdictClean, policy.OverrideKindAllow)
	require.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projectA))
	_, err := f.db.Exec(`UPDATE artifact_status SET status = ?, quarantine_reason = ? WHERE artifact_id = ?`,
		string(model.StatusPendingScan), model.ScanUnavailableReason, f.artifact)
	require.NoError(t, err)
	_, err = f.db.Exec(`UPDATE policy_overrides SET kind = 'deny'`)
	require.NoError(t, err)

	for _, method := range []string{http.MethodHead, http.MethodGet} {
		req := httptest.NewRequest(method, "/v2/library/flagged/manifests/1.0", nil)
		req = req.WithContext(project.WithContext(req.Context(), f.projectA))
		w := httptest.NewRecorder()
		f.adapter.ServeHTTP(w, req)
		assert.Equal(t, http.StatusForbidden, w.Code, method)
		assert.Empty(t, w.Header().Get("Retry-After"), method)
	}
}
