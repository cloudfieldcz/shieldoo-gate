package adapter_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/license"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/cloudfieldcz/shieldoo-gate/internal/sbom"
)

// licenseGateFixture has an allowlist ("strict") project and a project that
// inherits a blocklist-only global policy. No artifact has license metadata.
type licenseGateFixture struct {
	db     *config.GateDB
	eng    *policy.Engine
	store  sbom.Storage
	strict context.Context
	lax    context.Context
}

func setupLicenseGate(t *testing.T) licenseGateFixture {
	t.Helper()
	adapter.ResetLicenseBlockedDebounce()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	blobs, err := local.NewLocalCacheStore(t.TempDir(), 1)
	require.NoError(t, err)
	store := sbom.NewStorage(db, blobs, "")
	resolver := license.NewResolver(db, license.ResolverConfig{Global: license.Policy{Blocked: []string{"GPL-3.0-only"}, Source: "global"}})
	eng := policy.NewEngine(policy.EngineConfig{}, db,
		policy.WithLicenseEvaluator(license.NewEvaluator(), resolver, store, license.ActionAllow))
	now := time.Now().UTC()
	mk := func(label, allowed string) context.Context {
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
		return project.WithContext(context.Background(), &project.Project{ID: id, Label: label})
	}
	return licenseGateFixture{db: db, eng: eng, store: store, strict: mk("strict", `["MIT"]`), lax: mk("lax", "")}
}

// The cache-hit license gate is shared by every adapter; each ecosystem's
// cache-hit path (GET, post-lock re-check, Docker manifest HEAD) calls it.
func TestCheckCacheHitLicensePolicy_NoMetadataStrictProject_Returns403PerEcosystem(t *testing.T) {
	f := setupLicenseGate(t)
	for _, id := range []string{
		"pypi:requests:2.32.0:requests-2.32.0-py3-none-any.whl",
		"npm:left-pad:1.3.0",
		"nuget:newtonsoft.json:13.0.3",
		"maven:org.example:lib:1.0:jar",
		"rubygems:rake:13.0.0",
		"go:github.com_x_y:v1.0.0",
		"docker:docker.io_library_alpine:3.20",
	} {
		w := httptest.NewRecorder()
		assert.True(t, adapter.CheckCacheHitLicensePolicy(w, f.strict, f.eng, f.db, id), id)
		assert.Equal(t, http.StatusForbidden, w.Code, id)

		w = httptest.NewRecorder()
		assert.False(t, adapter.CheckCacheHitLicensePolicy(w, f.lax, f.eng, f.db, id), "lax project follows on_sbom_error=allow: %s", id)
	}
}

func TestCheckCacheHitLicensePolicy_KnownAllowedLicense_StrictProjectServed(t *testing.T) {
	f := setupLicenseGate(t)
	now := time.Now().UTC()
	_, err := f.db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES ('npm:left-pad:1.3.0', 'npm', 'left-pad', '1.3.0', '', 'abc', 1, ?, ?, '')`, now, now)
	require.NoError(t, err)
	require.NoError(t, f.store.WriteLicensesOnly(context.Background(), "npm:left-pad:1.3.0", []string{"MIT"}, "test"))
	assert.False(t, adapter.CheckCacheHitLicensePolicy(httptest.NewRecorder(), f.strict, f.eng, f.db, "npm:left-pad:1.3.0"))
}

// A docker pull probes the manifest with HEAD and then GETs it; both hit the
// cache-hit license gate. One refused pull writes one LICENSE_BLOCKED row.
func TestCheckCacheHitLicensePolicy_RepeatedBlock_AuditsOncePerInterval(t *testing.T) {
	f := setupLicenseGate(t)
	id := "docker:docker.io_library_alpine:3.20"
	for i := 0; i < 3; i++ {
		w := httptest.NewRecorder()
		require.True(t, adapter.CheckCacheHitLicensePolicy(w, f.strict, f.eng, f.db, id))
		require.Equal(t, http.StatusForbidden, w.Code, "every request is still refused")
	}
	assert.Equal(t, 1, countAudit(t, f.db, model.EventLicenseBlocked))

	require.True(t, adapter.CheckCacheHitLicensePolicy(httptest.NewRecorder(), f.strict, f.eng, f.db, "npm:left-pad:1.3.0"))
	assert.Equal(t, 2, countAudit(t, f.db, model.EventLicenseBlocked), "another artifact audits")
}

// insertSoftLicenseQuarantine stores a cached pypi artifact with a soft
// license quarantine from the global policy and no sbom_metadata row.
func insertSoftLicenseQuarantine(t *testing.T, f licenseGateFixture, id string) *model.ArtifactStatus {
	t.Helper()
	now := time.Now().UTC()
	_, err := f.db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES (?, 'pypi', 'gpl', '1.0', '', 'abc', 1, ?, ?, '')`, id, now, now)
	require.NoError(t, err)
	return &model.ArtifactStatus{ArtifactID: id, Status: model.StatusQuarantined,
		QuarantineReason: model.SoftLicenseReason(`license "GPL-3.0-only" blocked by global policy`)}
}

// A soft license quarantine is served to a project without an override only
// when that project's license policy evaluated stored licenses and allowed
// them. Missing license metadata keeps it blocked: the lax project inherits
// the global GPL block, which the gate cannot check without the licenses.
func TestQuarantineBlocks_SoftLicenseNoMetadata_LaxProject_Blocks(t *testing.T) {
	f := setupLicenseGate(t)
	st := insertSoftLicenseQuarantine(t, f, "pypi:gpl:1.0")
	assert.True(t, adapter.QuarantineBlocks(f.lax, f.db, f.eng, "pypi:gpl:1.0", st))
	assert.True(t, adapter.QuarantineBlocks(f.strict, f.db, f.eng, "pypi:gpl:1.0", st))
}

func TestQuarantineBlocks_SoftLicenseWithMetadata_ProjectPolicyDecides(t *testing.T) {
	f := setupLicenseGate(t)
	st := insertSoftLicenseQuarantine(t, f, "pypi:gpl:1.0")
	require.NoError(t, f.store.WriteLicensesOnly(context.Background(), "pypi:gpl:1.0", []string{"GPL-3.0-only"}, "test"))
	assert.True(t, adapter.QuarantineBlocks(f.lax, f.db, f.eng, "pypi:gpl:1.0", st), "lax inherits the global GPL block")

	now := time.Now().UTC()
	res, err := f.db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled) VALUES ('gplok', '', '', ?, 'test', 1)`, now)
	require.NoError(t, err)
	id, _ := res.LastInsertId()
	_, err = f.db.Exec(`INSERT INTO project_license_policy (project_id, mode, blocked_json, warned_json, allowed_json, unknown_action, updated_at, updated_by)
		VALUES (?, 'override', '[]', '[]', '[]', 'allow', ?, 'test')`, id, now)
	require.NoError(t, err)
	ok := project.WithContext(context.Background(), &project.Project{ID: id, Label: "gplok"})
	assert.False(t, adapter.QuarantineBlocks(ok, f.db, f.eng, "pypi:gpl:1.0", st), "a project whose policy allows GPL is served")
}

// An sbom_metadata row with an empty license list means the licenses were
// evaluated and none were found: the project's own policy decides. Only a
// missing row keeps the quarantine blocking.
func TestQuarantineBlocks_SoftLicenseEmptyLicenseList_LaxProjectServed(t *testing.T) {
	f := setupLicenseGate(t)
	st := insertSoftLicenseQuarantine(t, f, "pypi:gpl:1.0")
	_, err := f.db.Exec(`INSERT INTO sbom_metadata (artifact_id, format, blob_path, size_bytes, component_count, licenses_json, generated_at, generator)
		VALUES ('pypi:gpl:1.0', 'cyclonedx-json', '', 0, 0, '[]', ?, 'trivy')`, time.Now().UTC())
	require.NoError(t, err)
	assert.False(t, adapter.QuarantineBlocks(f.lax, f.db, f.eng, "pypi:gpl:1.0", st), "evaluated, no licenses: lax policy serves")
	assert.True(t, adapter.QuarantineBlocks(f.strict, f.db, f.eng, "pypi:gpl:1.0", st), "an allowlist admits no unknown license")
}
