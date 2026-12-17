package adapter_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
)

type gateFixture struct {
	db       *config.GateDB
	eng      *policy.Engine
	ctxA     context.Context
	ctxB     context.Context
	artifact string
}

func setupGateFixture(t *testing.T, kindA string) gateFixture {
	t.Helper()
	adapter.ResetServedUnderOverrideDebounce()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	now := time.Now().UTC()
	mk := func(label string) context.Context {
		res, err := db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
			VALUES (?, '', '', ?, 'test', 1)`, label, now)
		require.NoError(t, err)
		id, _ := res.LastInsertId()
		return project.WithContext(context.Background(), &project.Project{ID: id, Label: label})
	}
	f := gateFixture{db: db, eng: policy.NewEngine(policy.EngineConfig{}, db), ctxA: mk("a"), ctxB: mk("b"), artifact: "npm:evil:1.0.0"}
	_, err = db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES (?, 'npm', 'evil', '1.0.0', '', 'abc', 1, ?, ?, '')`, f.artifact, now, now)
	require.NoError(t, err)
	if kindA != "" {
		pa := project.FromContext(f.ctxA)
		_, err = db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
			VALUES ('npm', 'evil', '1.0.0', 'version', ?, ?, 'test', 'test', ?, FALSE)`, kindA, pa.ID, now)
		require.NoError(t, err)
	}
	return f
}

var softMalicious = model.SoftReason("verdict MALICIOUS meets block threshold")

func quarantined(reason string) *model.ArtifactStatus {
	return &model.ArtifactStatus{Status: model.StatusQuarantined, QuarantineReason: reason}
}

func TestQuarantineBlocks_NotQuarantined_ReturnsFalse(t *testing.T) {
	f := setupGateFixture(t, "")
	assert.False(t, adapter.QuarantineBlocks(f.ctxB, f.db, f.eng, f.artifact, nil))
	assert.False(t, adapter.QuarantineBlocks(f.ctxB, f.db, f.eng, f.artifact, &model.ArtifactStatus{Status: model.StatusClean}))
}

func TestQuarantineBlocks_SoftQuarantineWithProjectAllow_ReturnsFalseOnlyForOwner(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindAllow)
	st := quarantined(softMalicious)
	assert.False(t, adapter.QuarantineBlocks(f.ctxA, f.db, f.eng, f.artifact, st), "owner project passes")
	assert.True(t, adapter.QuarantineBlocks(f.ctxB, f.db, f.eng, f.artifact, st), "other project stays blocked")
	assert.True(t, adapter.QuarantineBlocks(context.Background(), f.db, f.eng, f.artifact, st), "no project stays blocked")
}

func TestQuarantineBlocks_HardQuarantine_ReturnsTrueEvenWithAllow(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindAllow)
	for _, reason := range []string{"", "manual quarantine via API", "INTEGRITY VIOLATION: x", "sandbox behavioral analysis: y", "tag mutability detected: z", "threat feed: verdict MALICIOUS", "verdict MALICIOUS meets block threshold"} {
		assert.True(t, adapter.QuarantineBlocks(f.ctxA, f.db, f.eng, f.artifact, quarantined(reason)), reason)
	}
}

func TestQuarantineBlocks_ProjectDeny_ReturnsTrue(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindDeny)
	assert.True(t, adapter.QuarantineBlocks(f.ctxA, f.db, f.eng, f.artifact, quarantined(softMalicious)))
}

func TestQuarantineBlocks_NilEngine_ReturnsTrue(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindAllow)
	assert.True(t, adapter.QuarantineBlocks(f.ctxA, f.db, nil, f.artifact, quarantined(softMalicious)))
}

func countAudit(t *testing.T, db *config.GateDB, ev model.EventType) int {
	t.Helper()
	var n int
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM audit_log WHERE event_type = ?`, string(ev)))
	return n
}

func TestQuarantineBlocks_SoftServedUnderOverride_WritesAudit(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindAllow)
	require.False(t, adapter.QuarantineBlocks(f.ctxA, f.db, f.eng, f.artifact, quarantined(softMalicious)))
	assert.Equal(t, 1, countAudit(t, f.db, model.EventServedUnderOverride))
	var reason string
	var pid int64
	require.NoError(t, f.db.QueryRow(`SELECT reason, project_id FROM audit_log WHERE event_type = ?`, string(model.EventServedUnderOverride)).Scan(&reason, &pid))
	assert.Contains(t, reason, "override_id=")
	assert.Contains(t, reason, softMalicious)
	assert.Equal(t, project.FromContext(f.ctxA).ID, pid)
}

// Cache hits are hot: a SERVED_UNDER_OVERRIDE row is written at most once
// per (artifact, project, override) and interval, not on every hit.
func TestQuarantineBlocks_RepeatedCacheHits_AuditsOncePerInterval(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindAllow)
	for i := 0; i < 5; i++ {
		require.False(t, adapter.QuarantineBlocks(f.ctxA, f.db, f.eng, f.artifact, quarantined(softMalicious)))
	}
	assert.Equal(t, 1, countAudit(t, f.db, model.EventServedUnderOverride))

	// A new override for the same project audits again.
	_, err := f.db.Exec(`UPDATE policy_overrides SET revoked = TRUE`)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('npm', 'evil', '1.0.0', 'version', 'allow', ?, 'again', 'test', ?, FALSE)`, project.FromContext(f.ctxA).ID, time.Now().UTC())
	require.NoError(t, err)
	require.False(t, adapter.QuarantineBlocks(f.ctxA, f.db, f.eng, f.artifact, quarantined(softMalicious)))
	assert.Equal(t, 2, countAudit(t, f.db, model.EventServedUnderOverride))
}

func TestQuarantineBlocks_ScanPending_BlocksWithoutAllow(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindAllow)
	st := &model.ArtifactStatus{Status: model.StatusPendingScan, QuarantineReason: model.ScanUnavailableReason}
	assert.False(t, adapter.QuarantineBlocks(f.ctxA, f.db, f.eng, f.artifact, st), "owner project passes")
	assert.True(t, adapter.QuarantineBlocks(f.ctxB, f.db, f.eng, f.artifact, st), "unscanned artifact is not served to other projects")
	manual := &model.ArtifactStatus{Status: model.StatusPendingScan}
	assert.False(t, adapter.QuarantineBlocks(f.ctxB, f.db, f.eng, f.artifact, manual), "a manual rescan keeps serving")
}

func TestSharedStatus_RetryLaterBase_ReturnsPendingScan(t *testing.T) {
	st, reason, at := adapter.SharedStatus(policy.PolicyResult{
		Action: policy.ActionAllow, OverrideKind: policy.OverrideKindAllow,
		BaseAction: policy.ActionRetryLater, BaseReason: model.ScanUnavailableReason,
	}, time.Now())
	assert.Equal(t, model.StatusPendingScan, st)
	assert.Equal(t, model.ScanUnavailableReason, reason)
	assert.Nil(t, at)
}

func TestSharedStatus_AllowOverrideOnBlockedBase_ReturnsQuarantined(t *testing.T) {
	now := time.Now().UTC()
	st, reason, at := adapter.SharedStatus(policy.PolicyResult{
		Action: policy.ActionAllow, OverrideKind: policy.OverrideKindAllow,
		BaseAction: policy.ActionBlock, BaseReason: "verdict MALICIOUS meets block threshold",
	}, now)
	assert.Equal(t, model.StatusQuarantined, st)
	assert.Equal(t, "verdict MALICIOUS meets block threshold", reason)
	require.NotNil(t, at)
}

func TestSharedStatus_DenyOverrideOnCleanBase_ReturnsClean(t *testing.T) {
	st, reason, at := adapter.SharedStatus(policy.PolicyResult{
		Action: policy.ActionBlock, OverrideKind: policy.OverrideKindDeny, BaseAction: policy.ActionAllow,
	}, time.Now())
	assert.Equal(t, model.StatusClean, st)
	assert.Empty(t, reason)
	assert.Nil(t, at)
}

func TestSharedStatus_NoOverride_MapsAction(t *testing.T) {
	st, _, _ := adapter.SharedStatus(policy.PolicyResult{Action: policy.ActionAllowWithWarning}, time.Now())
	assert.Equal(t, model.StatusClean, st)
	st, reason, _ := adapter.SharedStatus(policy.PolicyResult{Action: policy.ActionQuarantine, Reason: "suspicious"}, time.Now())
	assert.Equal(t, model.StatusQuarantined, st)
	assert.Equal(t, "suspicious", reason)
}
