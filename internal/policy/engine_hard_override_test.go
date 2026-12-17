package policy_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
)

// Security invariant 1: a project ALLOW override never serves a hard
// verdict, on the first fetch either (no artifact_status row exists yet).

func TestEngine_EvaluateReport_AllowOverrideOnIntegrityScannerBlock_Blocks(t *testing.T) {
	for _, scannerID := range []string{"builtin-threat-feed", "hash-verifier"} {
		t.Run(scannerID, func(t *testing.T) {
			db := setupTestDB(t)
			pid := insertTestProject(t, db, "acme")
			insertTestOverride(t, db, "pypi", "evil", "1.0", "version", "allow", &pid)
			ctx := withProject(context.Background(), pid, "acme")
			eng := policy.NewEngine(defaultEngineConfig(), db)

			r := eng.EvaluateReport(ctx, pypiArtifact("evil", "1.0"), maliciousFrom(scannerID))
			assert.Equal(t, policy.ActionBlock, r.Action, "an ALLOW override must not serve a hard verdict")
			assert.True(t, model.IsHardQuarantine(r.Reason), r.Reason)
			assert.Equal(t, r.BaseReason, r.Reason)
			assert.Zero(t, r.OverrideID, "the override did not decide the result")
			assert.Empty(t, r.OverrideKind)
		})
	}
}

func TestEngine_EvaluateReport_DenyOverrideOnIntegrityScannerBlock_Blocks(t *testing.T) {
	db := setupTestDB(t)
	pid := insertTestProject(t, db, "acme")
	id := insertTestOverride(t, db, "pypi", "evil", "1.0", "version", "deny", &pid)
	ctx := withProject(context.Background(), pid, "acme")
	eng := policy.NewEngine(defaultEngineConfig(), db)

	r := eng.EvaluateReport(ctx, pypiArtifact("evil", "1.0"), maliciousFrom("builtin-threat-feed"))
	assert.Equal(t, policy.ActionBlock, r.Action)
	assert.Equal(t, id, r.OverrideID)
	assert.Equal(t, policy.OverrideKindDeny, r.OverrideKind)
}

func TestEngine_EvaluateReport_AllowOverrideOnSoftScannerBlock_Allows(t *testing.T) {
	db := setupTestDB(t)
	pid := insertTestProject(t, db, "acme")
	id := insertTestOverride(t, db, "pypi", "fp", "1.0", "version", "allow", &pid)
	ctx := withProject(context.Background(), pid, "acme")
	eng := policy.NewEngine(defaultEngineConfig(), db)

	r := eng.EvaluateReport(ctx, pypiArtifact("fp", "1.0"), maliciousFrom("guarddog"))
	assert.Equal(t, policy.ActionAllow, r.Action, "a soft verdict stays overridable")
	assert.Equal(t, id, r.OverrideID)
	assert.False(t, model.IsHardQuarantine(r.BaseReason), r.BaseReason)
}
