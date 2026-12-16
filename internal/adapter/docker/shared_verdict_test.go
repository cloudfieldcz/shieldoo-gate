package docker_test

import (
	"bytes"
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
	"github.com/cloudfieldcz/shieldoo-gate/internal/license"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/cloudfieldcz/shieldoo-gate/internal/sbom"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// licenseDocker is a docker fixture with license enforcement: a clean image
// with a GPL-3.0-only license, a configurable global block list, and two
// projects with their own license policies.
type licenseDocker struct {
	adapter  *docker.DockerAdapter
	db       *config.GateDB
	sbom     sbom.Storage
	projA    *project.Project
	projB    *project.Project
	artifact string
}

const gpl = "GPL-3.0-only"

// setupLicenseDocker builds the fixture. globalBlocked is the global block
// list; aBlocked and bBlocked, when not nil, give the project an override
// license policy with that block list.
func setupLicenseDocker(t *testing.T, globalBlocked []string, aBlocked, bBlocked *string) *licenseDocker {
	t.Helper()
	adapter.ResetLicenseBlockedDebounce()
	reg := httptest.NewServer(registry.New())
	t.Cleanup(reg.Close)
	host := strings.TrimPrefix(reg.URL, "http://")
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	require.NoError(t, crane.Push(img, host+"/library/gpl:1.0"))

	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)
	blobs, err := local.NewLocalCacheStore(t.TempDir(), 1)
	require.NoError(t, err)
	store := sbom.NewStorage(db, blobs, "")

	sc := &dockerTestScanner{
		name:       "trivy",
		ecosystems: []scanner.Ecosystem{scanner.EcosystemDocker},
		scanFn: func(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{ScannerID: "trivy", Verdict: scanner.VerdictClean, Confidence: 1, Licenses: []string{gpl}}, nil
		},
	}
	resolver := license.NewResolver(db, license.ResolverConfig{Global: license.Policy{Blocked: globalBlocked, Source: "global"}})
	eng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict: scanner.VerdictMalicious, QuarantineIfVerdict: scanner.VerdictSuspicious, MinimumConfidence: 0.7,
	}, db, policy.WithLicenseEvaluator(license.NewEvaluator(), resolver, store, license.ActionAllow))
	a := docker.NewDockerAdapter(db, cacheStore, cacheStore,
		scanner.NewEngine([]scanner.Scanner{sc}, 30*time.Second, 0), eng,
		config.DockerUpstreamConfig{DefaultRegistry: reg.URL})

	now := time.Now().UTC()
	mk := func(label string, blocked *string) *project.Project {
		res, err := db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
			VALUES (?, '', '', ?, 'test', 1)`, label, now)
		require.NoError(t, err)
		id, _ := res.LastInsertId()
		if blocked != nil {
			_, err = db.Exec(`INSERT INTO project_license_policy
				(project_id, mode, blocked_json, warned_json, allowed_json, unknown_action, updated_at, updated_by)
				VALUES (?, 'override', ?, '[]', '[]', 'allow', ?, 'test')`, id, *blocked, now)
			require.NoError(t, err)
		}
		return &project.Project{ID: id, Label: label}
	}
	return &licenseDocker{
		adapter: a, db: db, sbom: store,
		projA: mk("team-a", aBlocked), projB: mk("team-b", bBlocked),
		artifact: "docker:" + docker.MakeSafeName("docker.io", "library/gpl") + ":1.0",
	}
}

func (f *licenseDocker) do(t *testing.T, method string, p *project.Project) int {
	t.Helper()
	req := httptest.NewRequest(method, "/v2/library/gpl/manifests/1.0", nil)
	req = req.WithContext(project.WithContext(req.Context(), p))
	w := httptest.NewRecorder()
	f.adapter.ServeHTTP(w, req)
	return w.Code
}

func (f *licenseDocker) seedLicenses(t *testing.T) {
	t.Helper()
	require.NoError(t, f.sbom.WriteLicensesOnly(context.Background(), f.artifact, []string{gpl}, "test"))
}

func strp(s string) *string { return &s }

// TestDockerAdapter_StrictProjectLicense_DoesNotBlockOtherProjects pins I-A:
// B's strict project license policy must not quarantine the shared row, so
// A's docker HEAD probe still passes.
func TestDockerAdapter_StrictProjectLicense_DoesNotBlockOtherProjects(t *testing.T) {
	f := setupLicenseDocker(t, nil, nil, strp(`["`+gpl+`"]`))

	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projB), "B's own license policy blocks B")
	f.seedLicenses(t)
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodHead, f.projA), "B's block must not reach A's HEAD")
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projA))
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projB), "B stays blocked on a cache hit")
}

// TestDockerAdapter_StrictProjectLicense_HeadOnCacheHit_Returns403 pins that a
// manifest HEAD applies the requesting project's license policy on a cache
// hit exactly like GET does (security invariant 1: every serve path, HEAD or
// GET). The shared status is CLEAN, so only the project decision blocks B.
func TestDockerAdapter_StrictProjectLicense_HeadOnCacheHit_Returns403(t *testing.T) {
	f := setupLicenseDocker(t, nil, nil, strp(`["`+gpl+`"]`))

	require.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projA), "A pulls and caches the image")
	f.seedLicenses(t)
	var status string
	require.NoError(t, f.db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = ?`, f.artifact).Scan(&status))
	require.Equal(t, string(model.StatusClean), status)

	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projB), "GET applies B's license policy")
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodHead, f.projB), "HEAD must apply B's license policy like GET")
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodHead, f.projA), "A's HEAD is unaffected")

	var n int
	require.NoError(t, f.db.QueryRow(
		`SELECT COUNT(*) FROM audit_log WHERE artifact_id = ? AND event_type = ? AND project_id = ?`,
		f.artifact, string(model.EventLicenseBlocked), f.projB.ID).Scan(&n))
	assert.Equal(t, 1, n, "a refused HEAD + GET pull writes one LICENSE_BLOCKED row for B")
}

// TestDockerAdapter_GlobalLicenseQuarantine_PermissiveProjectServed pins that
// a soft license quarantine from the global policy is re-evaluated against the
// requesting project's own license policy on HEAD and GET.
func TestDockerAdapter_GlobalLicenseQuarantine_PermissiveProjectServed(t *testing.T) {
	f := setupLicenseDocker(t, []string{gpl}, strp(`[]`), nil)

	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projB), "B inherits the global block")
	f.seedLicenses(t)
	var reason string
	require.NoError(t, f.db.QueryRow(`SELECT quarantine_reason FROM artifact_status WHERE artifact_id = ?`, f.artifact).Scan(&reason))
	assert.True(t, model.IsLicenseQuarantine(reason), reason)

	assert.Equal(t, http.StatusOK, f.do(t, http.MethodHead, f.projA), "A's license policy allows the license")
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projA))
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodHead, f.projA), "cache hit")
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodHead, f.projB))
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projB))
}

// TestDockerAdapter_HardQuarantine_CacheMissWithAllow_Returns403 pins I1: an
// ALLOW override never serves a hard-quarantined image on a cache miss, and
// the pull does not overwrite the hard reason.
func TestDockerAdapter_HardQuarantine_CacheMissWithAllow_Returns403(t *testing.T) {
	f := setupTwoProjectDocker(t)
	now := time.Now().UTC()
	_, err := f.db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES (?, 'docker', 'x', '1.0', '', '', 0, ?, ?, '')`, f.artifact, now, now)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES (?, 'QUARANTINED', 'manual quarantine via API', ?)`, f.artifact, now)
	require.NoError(t, err)

	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projectA))
	var reason string
	require.NoError(t, f.db.QueryRow(`SELECT quarantine_reason FROM artifact_status WHERE artifact_id = ?`, f.artifact).Scan(&reason))
	assert.Equal(t, "manual quarantine via API", reason)
}

// TestDockerAdapter_SoftServedUnderOverride_WritesAudit pins I4 on the fresh
// pipeline and on the cache hit. Further cache hits within the debounce
// interval write no more rows.
func TestDockerAdapter_SoftServedUnderOverride_WritesAudit(t *testing.T) {
	f := setupTwoProjectDocker(t)
	require.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projectA))
	require.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projectA))
	require.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projectA))
	require.Equal(t, http.StatusOK, f.do(t, http.MethodHead, f.projectA))
	var n int
	require.NoError(t, f.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE event_type = ? AND project_id = ?`,
		string(model.EventServedUnderOverride), f.projectA.ID).Scan(&n))
	assert.Equal(t, 2, n)
}

// TestDockerPush_AllowOverride_StoresSharedVerdict pins M2: the push path
// writes the shared verdict, not the override decision.
func TestDockerPush_AllowOverride_StoresSharedVerdict(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)
	blobBackend, err := local.NewLocalCacheStore(t.TempDir(), 0)
	require.NoError(t, err)
	sc := &dockerTestScanner{
		name: "flagger", ecosystems: []scanner.Ecosystem{scanner.EcosystemDocker},
		scanFn: func(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{ScannerID: "flagger", Verdict: scanner.VerdictMalicious, Confidence: 1}, nil
		},
	}
	eng := policy.NewEngine(policy.EngineConfig{BlockIfVerdict: scanner.VerdictMalicious, MinimumConfidence: 0.7}, db)
	a := docker.NewDockerAdapterWithPush(db, cacheStore, scanner.NewEngine([]scanner.Scanner{sc}, 30*time.Second, 0), eng,
		config.DockerUpstreamConfig{DefaultRegistry: "https://registry-1.docker.io", Push: config.DockerPushConfig{Enabled: true}},
		docker.NewBlobStore(blobBackend, "docker-push"))

	now := time.Now().UTC()
	res, err := db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled) VALUES ('team-a', '', '', ?, 'test', 1)`, now)
	require.NoError(t, err)
	pid, _ := res.LastInsertId()
	safe := docker.MakeSafeName("", "myteam/myapp")
	_, err = db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('docker', ?, '', 'package', 'allow', ?, 't', 't', ?, FALSE)`, safe, pid, now)
	require.NoError(t, err)

	body := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json"}`)
	req := httptest.NewRequest(http.MethodPut, "/v2/myteam/myapp/manifests/v1.0", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
	req = req.WithContext(project.WithContext(req.Context(), &project.Project{ID: pid, Label: "team-a"}))
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())

	var status, reason string
	require.NoError(t, db.QueryRow(`SELECT status, quarantine_reason FROM artifact_status WHERE artifact_id = ?`, "docker:"+safe+":v1.0").Scan(&status, &reason))
	assert.Equal(t, string(model.StatusQuarantined), status)
	assert.False(t, model.IsHardQuarantine(reason), reason)
}

// TestDockerAdapter_AllowlistProjectNoLicenseMetadata_CacheHitReturns403 pins
// #396: a CLEAN cache hit without any license metadata is not served to a
// project whose license policy is an allowlist — on HEAD or GET — while a
// project without an allowlist still follows on_sbom_error (allow).
func TestDockerAdapter_AllowlistProjectNoLicenseMetadata_CacheHitReturns403(t *testing.T) {
	f := setupLicenseDocker(t, nil, nil, nil)
	_, err := f.db.Exec(`INSERT INTO project_license_policy
		(project_id, mode, blocked_json, warned_json, allowed_json, unknown_action, updated_at, updated_by)
		VALUES (?, 'override', '[]', '[]', '["MIT"]', 'allow', ?, 'test')`, f.projB.ID, time.Now().UTC())
	require.NoError(t, err)

	require.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projA), "A pulls and caches the image")
	var meta int
	require.NoError(t, f.db.QueryRow(`SELECT COUNT(*) FROM sbom_metadata WHERE artifact_id = ?`, f.artifact).Scan(&meta))
	require.Zero(t, meta, "the cached image has no license metadata")

	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodHead, f.projB))
	assert.Equal(t, http.StatusForbidden, f.do(t, http.MethodGet, f.projB))
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodHead, f.projA))
	assert.Equal(t, http.StatusOK, f.do(t, http.MethodGet, f.projA))
}
