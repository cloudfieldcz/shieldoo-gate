package policy_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/license"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/cloudfieldcz/shieldoo-gate/internal/sbom"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// newPolicyLicenseEngine wires an engine whose global license policy is
// global. The artifact npm:nolicense:1.0 exists without license metadata.
func newPolicyLicenseEngine(t *testing.T, global license.Policy, onSBOMError license.Action) (*policy.Engine, *config.GateDB) {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	blobs, err := local.NewLocalCacheStore(t.TempDir(), 1)
	require.NoError(t, err)
	global.Source = "global"
	resolver := license.NewResolver(db, license.ResolverConfig{Global: global})
	eng := policy.NewEngine(defaultEngineConfig(), db,
		policy.WithLicenseEvaluator(license.NewEvaluator(), resolver, sbom.NewStorage(db, blobs, ""), onSBOMError))
	_, err = db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES ('npm:nolicense:1.0', 'npm', 'nolicense', '1.0', 'u', 's', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '/tmp')`)
	require.NoError(t, err)
	return eng, db
}

// projectWithPolicy creates a project with an override license policy and
// returns a context carrying it.
func projectWithPolicy(t *testing.T, db *config.GateDB, label, allowedJSON, unknownAction string) context.Context {
	t.Helper()
	now := time.Now().UTC()
	res, err := db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
		VALUES (?, '', '', ?, 'test', 1)`, label, now)
	require.NoError(t, err)
	id, _ := res.LastInsertId()
	_, err = db.Exec(`INSERT INTO project_license_policy
		(project_id, mode, blocked_json, warned_json, allowed_json, unknown_action, updated_at, updated_by)
		VALUES (?, 'override', '[]', '[]', ?, ?, ?, 'test')`, id, allowedJSON, unknownAction, now)
	require.NoError(t, err)
	return project.WithContext(context.Background(), &project.Project{ID: id, Label: label})
}

func TestEvaluateLicensesOnly_NoMetadataAllowlistPolicy_ReturnsBlock(t *testing.T) {
	eng, _ := newPolicyLicenseEngine(t, license.Policy{Allowed: []string{"MIT"}}, license.ActionAllow)

	r := eng.EvaluateLicensesOnly(context.Background(), "npm:nolicense:1.0")
	assert.Equal(t, policy.ActionBlock, r.Action)
	assert.Contains(t, r.Reason, "no license metadata")
	assert.True(t, len(r.Reason) > 8 && r.Reason[:8] == "license:", "reason is audited as LICENSE_BLOCKED: %q", r.Reason)
}

func TestEvaluateLicensesOnly_NoMetadataUnknownBlockPolicy_ReturnsBlock(t *testing.T) {
	eng, _ := newPolicyLicenseEngine(t, license.Policy{Blocked: []string{"GPL-3.0-only"}, UnknownAction: license.UnknownBlock}, license.ActionAllow)

	r := eng.EvaluateLicensesOnly(context.Background(), "npm:nolicense:1.0")
	assert.Equal(t, policy.ActionBlock, r.Action)
}

func TestEvaluateLicensesOnly_NoMetadataBlocklistOnlyPolicy_FollowsOnSBOMError(t *testing.T) {
	eng, _ := newPolicyLicenseEngine(t, license.Policy{Blocked: []string{"GPL-3.0-only"}, UnknownAction: license.UnknownWarn}, license.ActionAllow)
	assert.Equal(t, policy.ActionAllow, eng.EvaluateLicensesOnly(context.Background(), "npm:nolicense:1.0").Action)

	eng.SetOnSBOMError(license.ActionWarn)
	r := eng.EvaluateLicensesOnly(context.Background(), "npm:nolicense:1.0")
	assert.Equal(t, policy.ActionAllow, r.Action)
	assert.NotEmpty(t, r.Warnings)
}

func TestEvaluateLicensesOnly_NoMetadataStrictProject_BlocksOnlyStrictProject(t *testing.T) {
	eng, db := newPolicyLicenseEngine(t, license.Policy{Blocked: []string{"GPL-3.0-only"}}, license.ActionAllow)
	strict := projectWithPolicy(t, db, "strict", `["MIT","Apache-2.0"]`, "allow")
	lax := projectWithPolicy(t, db, "lax", `[]`, "allow")

	assert.Equal(t, policy.ActionBlock, eng.EvaluateLicensesOnly(strict, "npm:nolicense:1.0").Action,
		"an allowlist project is never served an artifact whose license was never evaluated")
	assert.Equal(t, policy.ActionAllow, eng.EvaluateLicensesOnly(lax, "npm:nolicense:1.0").Action)
	assert.Equal(t, policy.ActionAllow, eng.EvaluateLicensesOnly(context.Background(), "npm:nolicense:1.0").Action)
}

// The fresh-scan path must decide like the cache hit, otherwise the first
// pull of an artifact is served and the next one (a cache hit) is blocked.
func TestEvaluate_NoLicensesStrictProject_BlocksAndSharedRowIsSoftLicense(t *testing.T) {
	eng, db := newPolicyLicenseEngine(t, license.Policy{Allowed: []string{"MIT"}}, license.ActionAllow)
	lax := projectWithPolicy(t, db, "lax", `[]`, "allow")
	art := scanner.Artifact{ID: "npm:nolicense:1.0", Ecosystem: scanner.EcosystemNPM, Name: "nolicense", Version: "1.0"}
	clean := []scanner.ScanResult{{ScannerID: "trivy", Verdict: scanner.VerdictClean, Confidence: 1}}

	r := eng.Evaluate(context.Background(), art, clean)
	assert.Equal(t, policy.ActionBlock, r.Action, "global allowlist policy blocks an unevaluated license")
	_, base := r.SharedAction()
	assert.True(t, model.IsLicenseQuarantine(base), "shared row is a soft license quarantine: %q", base)

	r = eng.Evaluate(lax, art, clean)
	assert.Equal(t, policy.ActionAllow, r.Action, "a project without an allowlist follows on_sbom_error")
}

// A broken license policy lookup must not let the fresh pull through: the
// cache-hit gate fails closed, so the fresh path does too.
func TestEvaluate_LicenseResolverError_FailsClosed(t *testing.T) {
	eng, db := newPolicyLicenseEngine(t, license.Policy{Blocked: []string{"GPL-3.0-only"}}, license.ActionAllow)
	ctx := projectWithPolicy(t, db, "broken", `[]`, "allow")
	_, err := db.Exec(`DROP TABLE project_license_policy`)
	require.NoError(t, err)
	art := scanner.Artifact{ID: "npm:nolicense:1.0", Ecosystem: scanner.EcosystemNPM, Name: "nolicense", Version: "1.0"}
	clean := []scanner.ScanResult{{ScannerID: "trivy", Verdict: scanner.VerdictClean, Confidence: 1, Licenses: []string{"MIT"}}}

	r := eng.Evaluate(ctx, art, clean)
	assert.Equal(t, policy.ActionBlock, r.Action)
	assert.Contains(t, r.Reason, "fail-closed")
	assert.Equal(t, policy.ActionBlock, eng.EvaluateLicensesOnly(ctx, art.ID).Action, "the cache hit agrees")
}
