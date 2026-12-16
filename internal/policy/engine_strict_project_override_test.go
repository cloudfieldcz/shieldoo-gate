package policy_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// ADR-023: overrides apply only to the project that owns them.

func insertTestProject(t *testing.T, db *config.GateDB, label string) int64 {
	t.Helper()
	res, err := db.Exec(
		`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
		 VALUES (?, '', '', ?, 'test', 1)`, label, time.Now().UTC())
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

func insertTestOverride(t *testing.T, db *config.GateDB, eco, name, version, scope, kind string, projectID *int64) int64 {
	t.Helper()
	res, err := db.Exec(
		`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		 VALUES (?, ?, ?, ?, ?, ?, 'test', 'test', ?, 0)`,
		eco, name, version, scope, kind, projectID, time.Now().UTC())
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

func TestEngine_HasOverride_GlobalAllowRow_DoesNotMatch(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	insertTestOverride(t, db, "npm", "foo", "", "package", "allow", nil)

	engine := policy.NewEngine(policy.EngineConfig{}, db)

	_, ok := engine.HasOverride(withProject(context.Background(), projectID, "acme"), scanner.EcosystemNPM, "foo", "1.0.0")
	assert.False(t, ok, "a global (project_id IS NULL) row must not match any project")
}

func TestEngine_HasOverride_NoProjectOnContext_ReturnsFalse(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	insertTestOverride(t, db, "npm", "foo", "", "package", "allow", nil)
	insertTestOverride(t, db, "npm", "foo", "", "package", "allow", &projectID)

	engine := policy.NewEngine(policy.EngineConfig{}, db)

	_, ok := engine.HasOverride(context.Background(), scanner.EcosystemNPM, "foo", "1.0.0")
	assert.False(t, ok, "a request without a project must match no override")
}

func TestEngine_Evaluate_GlobalAllowRow_DoesNotAllowBlockedScan(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	insertTestOverride(t, db, "npm", "evil", "", "package", "allow", nil)

	engine := policy.NewEngine(policy.EngineConfig{BlockIfVerdict: scanner.VerdictMalicious, MinimumConfidence: 0.7}, db)
	artifact := scanner.Artifact{Ecosystem: scanner.EcosystemNPM, Name: "evil", Version: "1.0.0"}
	results := []scanner.ScanResult{{Verdict: scanner.VerdictMalicious, Confidence: 0.9}}

	res := engine.Evaluate(withProject(context.Background(), projectID, "acme"), artifact, results)
	assert.Equal(t, policy.ActionBlock, res.Action)
	assert.Empty(t, res.OverrideKind)
}

func TestEngine_EvaluateReport_ProjectAllowOverride_ReportsBaseVerdict(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	overrideID := insertTestOverride(t, db, "npm", "evil", "", "package", "allow", &projectID)

	engine := policy.NewEngine(policy.EngineConfig{BlockIfVerdict: scanner.VerdictMalicious, MinimumConfidence: 0.7}, db)
	artifact := scanner.Artifact{Ecosystem: scanner.EcosystemNPM, Name: "evil", Version: "1.0.0"}
	results := []scanner.ScanResult{{Verdict: scanner.VerdictMalicious, Confidence: 0.9}}

	res := engine.Evaluate(withProject(context.Background(), projectID, "acme"), artifact, results)
	assert.Equal(t, policy.ActionAllow, res.Action)
	assert.Equal(t, policy.OverrideKindAllow, res.OverrideKind)
	assert.Equal(t, overrideID, res.OverrideID)
	assert.Equal(t, policy.ActionBlock, res.BaseAction, "base verdict ignores the override")
	assert.Contains(t, res.BaseReason, "block threshold")
}

func TestEngine_EvaluateReport_ProjectDenyOverride_ReportsBaseVerdict(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	insertTestOverride(t, db, "npm", "lodash", "", "package", "deny", &projectID)

	engine := policy.NewEngine(policy.EngineConfig{BlockIfVerdict: scanner.VerdictMalicious, MinimumConfidence: 0.7}, db)
	artifact := scanner.Artifact{Ecosystem: scanner.EcosystemNPM, Name: "lodash", Version: "4.17.21"}
	results := []scanner.ScanResult{{Verdict: scanner.VerdictClean, Confidence: 0.9}}

	res := engine.Evaluate(withProject(context.Background(), projectID, "acme"), artifact, results)
	assert.Equal(t, policy.ActionBlock, res.Action)
	assert.Equal(t, policy.OverrideKindDeny, res.OverrideKind)
	assert.Equal(t, policy.ActionAllow, res.BaseAction)
}

func TestEngine_EvaluateReport_NoOverride_BaseEqualsAction(t *testing.T) {
	db := setupTestDB(t)
	engine := policy.NewEngine(policy.EngineConfig{BlockIfVerdict: scanner.VerdictMalicious, MinimumConfidence: 0.7}, db)
	artifact := scanner.Artifact{Ecosystem: scanner.EcosystemNPM, Name: "evil", Version: "1.0.0"}
	results := []scanner.ScanResult{{Verdict: scanner.VerdictMalicious, Confidence: 0.9}}

	res := engine.Evaluate(context.Background(), artifact, results)
	assert.Equal(t, policy.ActionBlock, res.Action)
	assert.Empty(t, res.OverrideKind)
	assert.Equal(t, int64(0), res.OverrideID)
}

func TestEngine_LookupOverrideForArtifact_ProjectScoped(t *testing.T) {
	db := setupTestDB(t)
	projectA := insertTestProject(t, db, "alpha")
	projectB := insertTestProject(t, db, "beta")
	now := time.Now().UTC()
	_, err := db.Exec(
		`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		 VALUES ('npm:evil:1.0.0', 'npm', 'evil', '1.0.0', '', 'abc', 1, ?, ?, '')`, now, now)
	require.NoError(t, err)
	allowID := insertTestOverride(t, db, "npm", "evil", "1.0.0", "version", "allow", &projectA)

	engine := policy.NewEngine(policy.EngineConfig{}, db)

	hit, ok := engine.LookupOverrideForArtifact(withProject(context.Background(), projectA, "alpha"), "npm:evil:1.0.0")
	require.True(t, ok)
	assert.Equal(t, allowID, hit.ID)
	assert.Equal(t, policy.OverrideKindAllow, hit.Kind)

	_, ok = engine.LookupOverrideForArtifact(withProject(context.Background(), projectB, "beta"), "npm:evil:1.0.0")
	assert.False(t, ok)

	_, ok = engine.LookupOverrideForArtifact(context.Background(), "npm:evil:1.0.0")
	assert.False(t, ok)
}

func TestPolicyResult_SharedAction_OverrideHit_ReturnsBase(t *testing.T) {
	r := policy.PolicyResult{Action: policy.ActionAllow, Reason: "override", OverrideKind: policy.OverrideKindAllow, BaseAction: policy.ActionBlock, BaseReason: "malicious"}
	a, reason := r.SharedAction()
	assert.Equal(t, policy.ActionBlock, a)
	assert.Equal(t, "malicious", reason)
}

func TestPolicyResult_SharedAction_NoOverride_ReturnsAction(t *testing.T) {
	r := policy.PolicyResult{Action: policy.ActionQuarantine, Reason: "suspicious"}
	a, reason := r.SharedAction()
	assert.Equal(t, policy.ActionQuarantine, a)
	assert.Equal(t, "suspicious", reason)
}
