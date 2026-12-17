package adapter_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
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

// Legacy artifact_status rows can carry a NULL quarantine_reason (migration
// 044 expects them). A NULL reason reads as empty, which is a hard
// quarantine (security invariant 1), not a status read error (#418).
func runNullReasonStatusTest(t *testing.T, db *config.GateDB) {
	t.Helper()
	id := fmt.Sprintf("npm:legacy-null-%d:1.0.0", time.Now().UnixNano())
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES (?, 'npm', 'legacy-null', '1.0.0', '', '', 0, ?, ?, '')`, id, now, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at)
		VALUES (?, 'QUARANTINED', NULL, ?)`, id, now)
	require.NoError(t, err)

	st, err := adapter.GetArtifactStatus(db, id)
	require.NoError(t, err)
	require.NotNil(t, st)
	assert.Equal(t, model.StatusQuarantined, st.Status)
	assert.Equal(t, "", st.QuarantineReason)
	assert.True(t, adapter.QuarantineBlocks(t.Context(), db, nil, id, st), "NULL reason is a hard quarantine")

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	assert.True(t, adapter.RefuseHardQuarantine(w, r, db, id))
	assert.Equal(t, http.StatusForbidden, w.Code, "cache-miss path refuses with 403, not 503")

	w = httptest.NewRecorder()
	adapter.RefuseCachedHit(w, r, db, nil, id, st)
	assert.Equal(t, http.StatusForbidden, w.Code, "cache-hit path refuses with 403, not 503")

	var reasons []string
	require.NoError(t, db.Select(&reasons, `SELECT reason FROM audit_log WHERE event_type = ? AND artifact_id = ? ORDER BY id`,
		string(model.EventBlocked), id))
	assert.Equal(t, []string{adapter.UncachedRefusalHardQuarantine, adapter.CachedRefusalQuarantined}, reasons)
}

func TestGetArtifactStatus_NullReason_ReturnsHardQuarantine(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	runNullReasonStatusTest(t, db)
}

// Runs against a real PostgreSQL when SGW_TEST_POSTGRES_DSN points at a
// scratch database.
func TestGetArtifactStatus_NullReasonPostgres_ReturnsHardQuarantine(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := config.InitDB(config.DatabaseConfig{Backend: "postgres", Postgres: config.PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	runNullReasonStatusTest(t, db)
}

// TestGetArtifactStatus_NullReasonWithProjectAllow_Returns403 pins #418 with
// an active project ALLOW override: a NULL reason is hard, so the ALLOW that
// lifts a soft quarantine for project A does not lift it (invariant 1).
func TestGetArtifactStatus_NullReasonWithProjectAllow_Returns403(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindAllow)
	require.False(t, adapter.QuarantineBlocks(f.ctxA, f.db, f.eng, f.artifact, quarantined(softMalicious)),
		"the ALLOW is active: it lifts a soft quarantine for A")

	_, err := f.db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at)
		VALUES (?, 'QUARANTINED', NULL, ?)`, f.artifact, time.Now().UTC())
	require.NoError(t, err)
	st, err := adapter.GetArtifactStatus(f.db, f.artifact)
	require.NoError(t, err)
	assert.True(t, adapter.QuarantineBlocks(f.ctxA, f.db, f.eng, f.artifact, st), "ALLOW does not lift a NULL-reason quarantine")

	r := httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(f.ctxA)
	w := httptest.NewRecorder()
	adapter.RefuseCachedHit(w, r, f.db, f.eng, f.artifact, st)
	assert.Equal(t, http.StatusForbidden, w.Code, "cache hit")
	w = httptest.NewRecorder()
	assert.True(t, adapter.RefuseHardQuarantine(w, r, f.db, f.artifact))
	assert.Equal(t, http.StatusForbidden, w.Code, "cache miss")

	var n int
	require.NoError(t, f.db.Get(&n, `SELECT COUNT(*) FROM audit_log WHERE event_type = ? AND artifact_id = ? AND project_id = ?`,
		string(model.EventBlocked), f.artifact, project.FromContext(f.ctxA).ID))
	assert.Equal(t, 2, n, "both refusals audited for project A")
}
