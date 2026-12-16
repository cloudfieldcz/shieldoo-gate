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

func quarantined(reason string) *model.ArtifactStatus {
	return &model.ArtifactStatus{Status: model.StatusQuarantined, QuarantineReason: reason}
}

func TestQuarantineBlocks_NotQuarantined_ReturnsFalse(t *testing.T) {
	f := setupGateFixture(t, "")
	assert.False(t, adapter.QuarantineBlocks(f.ctxB, f.eng, f.artifact, nil))
	assert.False(t, adapter.QuarantineBlocks(f.ctxB, f.eng, f.artifact, &model.ArtifactStatus{Status: model.StatusClean}))
}

func TestQuarantineBlocks_SoftQuarantineWithProjectAllow_ReturnsFalseOnlyForOwner(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindAllow)
	st := quarantined("verdict MALICIOUS meets block threshold")
	assert.False(t, adapter.QuarantineBlocks(f.ctxA, f.eng, f.artifact, st), "owner project passes")
	assert.True(t, adapter.QuarantineBlocks(f.ctxB, f.eng, f.artifact, st), "other project stays blocked")
	assert.True(t, adapter.QuarantineBlocks(context.Background(), f.eng, f.artifact, st), "no project stays blocked")
}

func TestQuarantineBlocks_HardQuarantine_ReturnsTrueEvenWithAllow(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindAllow)
	for _, reason := range []string{"", "manual quarantine via API", "INTEGRITY VIOLATION: x", "sandbox behavioral analysis: y", "tag mutability detected: z"} {
		assert.True(t, adapter.QuarantineBlocks(f.ctxA, f.eng, f.artifact, quarantined(reason)), reason)
	}
}

func TestQuarantineBlocks_ProjectDeny_ReturnsTrue(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindDeny)
	assert.True(t, adapter.QuarantineBlocks(f.ctxA, f.eng, f.artifact, quarantined("verdict MALICIOUS meets block threshold")))
}

func TestQuarantineBlocks_NilEngine_ReturnsTrue(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindAllow)
	assert.True(t, adapter.QuarantineBlocks(f.ctxA, nil, f.artifact, quarantined("verdict MALICIOUS meets block threshold")))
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
	st, _, _ = adapter.SharedStatus(policy.PolicyResult{Action: policy.ActionAllow, OverrideKind: policy.OverrideKindAllow, BaseAction: policy.ActionRetryLater, BaseReason: "required scanner unavailable"}, time.Now())
	assert.Equal(t, model.StatusQuarantined, st, "unscanned base fails closed for other projects")
}
