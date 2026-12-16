package docker_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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

// pushedImage is the #397 fixture: push enabled, a clean scanner, a license
// evaluator with a lax global policy, and three projects. Project A holds an
// override for the pushed image (kind chosen per test), project B holds none,
// and "strict" has an allowlist license policy. One image
// (myteam/myapp:v1.0, one layer) is pushed with no project context.
type pushedImage struct {
	adapter  *docker.DockerAdapter
	db       *config.GateDB
	projectA *project.Project
	projectB *project.Project
	strict   *project.Project
	artifact string
	digest   string // manifest digest
	layer    string // layer blob digest
}

func setupPushedImage(t *testing.T) *pushedImage {
	t.Helper()
	adapter.ResetServedUnderOverrideDebounce()
	adapter.ResetLicenseBlockedDebounce()

	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)
	sbomBlobs, err := local.NewLocalCacheStore(t.TempDir(), 1)
	require.NoError(t, err)

	clean := &dockerTestScanner{
		name:       "cleaner",
		ecosystems: []scanner.Ecosystem{scanner.EcosystemDocker},
		scanFn: func(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{ScannerID: "cleaner", Verdict: scanner.VerdictClean, Confidence: 1.0}, nil
		},
	}
	scanEngine := scanner.NewEngine([]scanner.Scanner{clean}, 30*time.Second, 0)
	resolver := license.NewResolver(db, license.ResolverConfig{Global: license.Policy{Blocked: []string{"GPL-3.0-only"}, Source: "global"}})
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
		MinimumConfidence:   0.7,
		OnScanError:         policy.ScanErrorModeQuarantine,
	}, db, policy.WithLicenseEvaluator(license.NewEvaluator(), resolver, sbom.NewStorage(db, sbomBlobs, ""), license.ActionAllow))

	cfg := config.DockerUpstreamConfig{
		DefaultRegistry: "https://registry-1.docker.io",
		Push:            config.DockerPushConfig{Enabled: true},
	}
	blobBackend, err := local.NewLocalCacheStore(t.TempDir(), 0)
	require.NoError(t, err)
	a := docker.NewDockerAdapterWithPush(db, cacheStore, scanEngine, policyEngine, cfg, docker.NewBlobStore(blobBackend, "docker-push"))

	now := time.Now().UTC()
	mkProject := func(label, allowed string) *project.Project {
		res, err := db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
			VALUES (?, '', '', ?, 'test', 1)`, label, now)
		require.NoError(t, err)
		id, _ := res.LastInsertId()
		if allowed != "" {
			_, err = db.Exec(`INSERT INTO project_license_policy
				(project_id, mode, blocked_json, warned_json, allowed_json, unknown_action, updated_at, updated_by)
				VALUES (?, 'override', '[]', '[]', ?, 'allow', ?, 'test')`, id, allowed, now)
			require.NoError(t, err)
		}
		return &project.Project{ID: id, Label: label}
	}
	f := &pushedImage{
		adapter:  a,
		db:       db,
		projectA: mkProject("team-a", ""),
		projectB: mkProject("team-b", ""),
		strict:   mkProject("strict", `["MIT"]`),
		artifact: "docker:" + docker.MakeSafeName("", "myteam/myapp") + ":v1.0",
	}

	// Push one layer, then a manifest that references it.
	layer := []byte("pushed layer bytes")
	sum := sha256.Sum256(layer)
	f.layer = "sha256:" + hex.EncodeToString(sum[:])
	w := f.serve(t, http.MethodPost, "/v2/myteam/myapp/blobs/uploads/", nil, nil)
	require.Equal(t, http.StatusAccepted, w.Code)
	w = f.serve(t, http.MethodPut, w.Header().Get("Location")+"?digest="+f.layer, nil, layer)
	require.Equal(t, http.StatusCreated, w.Code)

	manifest := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{"digest":%q}]}`, f.layer))
	w = f.serve(t, http.MethodPut, "/v2/myteam/myapp/manifests/v1.0", nil, manifest)
	require.Equal(t, http.StatusCreated, w.Code)
	f.digest = w.Header().Get("Docker-Content-Digest")
	require.NotEmpty(t, f.digest)
	return f
}

func (f *pushedImage) serve(t *testing.T, method, path string, p *project.Project, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if p != nil {
		req = req.WithContext(project.WithContext(req.Context(), p))
	}
	w := httptest.NewRecorder()
	f.adapter.ServeHTTP(w, req)
	return w
}

// paths are every pushed-image serve path the docker pull client uses.
func (f *pushedImage) paths() []struct{ method, path string } {
	return []struct{ method, path string }{
		{http.MethodHead, "/v2/myteam/myapp/manifests/v1.0"},
		{http.MethodGet, "/v2/myteam/myapp/manifests/v1.0"},
		{http.MethodHead, "/v2/myteam/myapp/manifests/" + f.digest},
		{http.MethodGet, "/v2/myteam/myapp/manifests/" + f.digest},
		{http.MethodGet, "/v2/myteam/myapp/blobs/" + f.layer},
	}
}

func (f *pushedImage) setStatus(t *testing.T, status model.Status, reason string) {
	t.Helper()
	_, err := f.db.Exec(`UPDATE artifact_status SET status = ?, quarantine_reason = ? WHERE artifact_id = ?`,
		string(status), reason, f.artifact)
	require.NoError(t, err)
}

func (f *pushedImage) addOverride(t *testing.T, p *project.Project, kind string) {
	t.Helper()
	_, err := f.db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('docker', ?, '', 'package', ?, ?, 'test override', 'test', ?, FALSE)`,
		docker.MakeSafeName("", "myteam/myapp"), kind, p.ID, time.Now().UTC())
	require.NoError(t, err)
}

func TestDockerPushServe_CleanImage_ServedOnEveryPath(t *testing.T) {
	f := setupPushedImage(t)
	for _, p := range f.paths() {
		assert.Equal(t, http.StatusOK, f.serve(t, p.method, p.path, f.projectB, nil).Code, "%s %s", p.method, p.path)
	}
}

// A pushed image whose shared row waits for a required scanner must not be
// served to a project without an ALLOW override (#397 part 1).
func TestDockerPushServe_ScanPending_Returns503OnManifestAndRefusesBlob(t *testing.T) {
	f := setupPushedImage(t)
	f.addOverride(t, f.projectA, policy.OverrideKindAllow)
	f.setStatus(t, model.StatusPendingScan, model.ScanUnavailableReason)

	for _, p := range f.paths() {
		w := f.serve(t, p.method, p.path, f.projectB, nil)
		if p.path == "/v2/myteam/myapp/blobs/"+f.layer {
			assert.Equal(t, http.StatusNotFound, w.Code, "blob of a scan-pending image must not be served")
			continue
		}
		assert.Equal(t, http.StatusServiceUnavailable, w.Code, "%s %s", p.method, p.path)
		assert.NotEmpty(t, w.Header().Get("Retry-After"), "%s %s", p.method, p.path)
	}
	for _, p := range f.paths() {
		assert.Equal(t, http.StatusOK, f.serve(t, p.method, p.path, f.projectA, nil).Code, "ALLOW owner: %s %s", p.method, p.path)
	}
}

// A soft quarantine is served only to the project with an ALLOW override.
func TestDockerPushServe_SoftQuarantine_AllowOwnerServedOthersRefused(t *testing.T) {
	f := setupPushedImage(t)
	f.addOverride(t, f.projectA, policy.OverrideKindAllow)
	f.setStatus(t, model.StatusQuarantined, model.SoftReason("scanner flagged"))

	for _, p := range f.paths() {
		assert.Equal(t, http.StatusOK, f.serve(t, p.method, p.path, f.projectA, nil).Code, "A: %s %s", p.method, p.path)
		assert.NotEqual(t, http.StatusOK, f.serve(t, p.method, p.path, f.projectB, nil).Code, "B: %s %s", p.method, p.path)
	}
}

// An override never lifts a hard quarantine (security invariant 1).
func TestDockerPushServe_HardQuarantine_RefusedEvenWithAllow(t *testing.T) {
	f := setupPushedImage(t)
	f.addOverride(t, f.projectA, policy.OverrideKindAllow)
	f.setStatus(t, model.StatusQuarantined, model.HardQuarantinePrefixManual)

	for _, p := range f.paths() {
		assert.NotEqual(t, http.StatusOK, f.serve(t, p.method, p.path, f.projectA, nil).Code, "%s %s", p.method, p.path)
	}
}

// A project DENY override blocks a clean pushed image for that project only
// (#397 part 2).
func TestDockerPushServe_DenyOverride_BlocksOnlyDenyingProject(t *testing.T) {
	f := setupPushedImage(t)
	f.addOverride(t, f.projectA, policy.OverrideKindDeny)

	for _, p := range f.paths() {
		w := f.serve(t, p.method, p.path, f.projectA, nil)
		assert.NotEqual(t, http.StatusOK, w.Code, "A deny: %s %s", p.method, p.path)
		assert.Empty(t, w.Header().Get("Docker-Content-Digest"), "A deny: %s %s", p.method, p.path)
		assert.Equal(t, http.StatusOK, f.serve(t, p.method, p.path, f.projectB, nil).Code, "B: %s %s", p.method, p.path)
	}
}

// A strict (allowlist) license policy blocks a pushed image without license
// metadata, the same as a pull-through cache hit (#397 part 2).
func TestDockerPushServe_StrictLicensePolicy_Blocks(t *testing.T) {
	f := setupPushedImage(t)

	for _, p := range f.paths() {
		assert.NotEqual(t, http.StatusOK, f.serve(t, p.method, p.path, f.strict, nil).Code, "strict: %s %s", p.method, p.path)
		assert.Equal(t, http.StatusOK, f.serve(t, p.method, p.path, f.projectB, nil).Code, "lax: %s %s", p.method, p.path)
	}
	var n int
	require.NoError(t, f.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE event_type = ?`, string(model.EventLicenseBlocked)).Scan(&n))
	assert.GreaterOrEqual(t, n, 1)
}

// A refused manifest GET writes a BLOCKED audit row, like the pull-through
// cache hit.
func TestDockerPushServe_RefusedManifestGet_WritesBlockedAudit(t *testing.T) {
	f := setupPushedImage(t)
	f.setStatus(t, model.StatusPendingScan, model.ScanUnavailableReason)

	require.Equal(t, http.StatusServiceUnavailable, f.serve(t, http.MethodGet, "/v2/myteam/myapp/manifests/v1.0", f.projectB, nil).Code)
	var reason string
	require.NoError(t, f.db.QueryRow(`SELECT reason FROM audit_log WHERE event_type = ? AND artifact_id = ?`,
		string(model.EventBlocked), f.artifact).Scan(&reason))
	assert.Equal(t, adapter.CachedRefusalScanPending, reason)
}

// Blob HEAD stays an existence probe: the push client stats every blob it has
// just uploaded, before any manifest references it. It delivers no bytes.
func TestDockerPushServe_BlobHead_ExistenceProbeUnaffectedByGates(t *testing.T) {
	f := setupPushedImage(t)
	f.addOverride(t, f.projectA, policy.OverrideKindDeny)
	assert.Equal(t, http.StatusOK, f.serve(t, http.MethodHead, "/v2/myteam/myapp/blobs/"+f.layer, f.projectA, nil).Code)
}
