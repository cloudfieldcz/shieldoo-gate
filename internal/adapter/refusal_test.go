package adapter_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
)

func TestWriteQuarantineRefusal_ScanPending_Returns503WithRetryAfter(t *testing.T) {
	eng := policy.NewEngine(policy.EngineConfig{RetryAfter: 40 * time.Second}, nil)
	w := httptest.NewRecorder()
	adapter.WriteQuarantineRefusal(context.Background(), w, eng, "npm:x:1.0.0",
		&model.ArtifactStatus{Status: model.StatusPendingScan, QuarantineReason: model.ScanUnavailableReason})

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	secs, err := strconv.Atoi(w.Header().Get("Retry-After"))
	require.NoError(t, err)
	assert.GreaterOrEqual(t, secs, 40)
	assert.Less(t, secs, 49)
	assert.Contains(t, w.Body.String(), "scanner unavailable")
}

func TestWriteQuarantineRefusal_NilEngine_Returns503WithDefaultRetryAfter(t *testing.T) {
	w := httptest.NewRecorder()
	adapter.WriteQuarantineRefusal(context.Background(), w, nil, "npm:x:1.0.0",
		&model.ArtifactStatus{Status: model.StatusPendingScan, QuarantineReason: model.ScanUnavailableReason})
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.NotEmpty(t, w.Header().Get("Retry-After"))
}

func TestWriteQuarantineRefusal_PolicyBlocks_Return403(t *testing.T) {
	for _, st := range []*model.ArtifactStatus{
		{Status: model.StatusQuarantined, QuarantineReason: softMalicious},
		{Status: model.StatusQuarantined, QuarantineReason: "manual quarantine via API"},
		{Status: model.StatusQuarantined, QuarantineReason: model.ScanUnavailableReason},
		{Status: model.StatusPendingScan, QuarantineReason: softMalicious},
	} {
		w := httptest.NewRecorder()
		adapter.WriteQuarantineRefusal(context.Background(), w, nil, "npm:x:1.0.0", st)
		assert.Equal(t, http.StatusForbidden, w.Code, "%s / %s", st.Status, st.QuarantineReason)
		assert.Empty(t, w.Header().Get("Retry-After"))
		assert.Contains(t, w.Body.String(), "quarantined")
	}
}

var pendingRow = &model.ArtifactStatus{Status: model.StatusPendingScan, QuarantineReason: model.ScanUnavailableReason}

func TestScanPendingRefusal_ProjectDeny_ReturnsFalse(t *testing.T) {
	f := setupGateFixture(t, policy.OverrideKindDeny)
	require.True(t, adapter.QuarantineBlocks(f.ctxA, f.db, f.eng, f.artifact, pendingRow))
	assert.False(t, adapter.ScanPendingRefusal(f.ctxA, f.eng, f.artifact, pendingRow), "DENY is a block")
	assert.True(t, adapter.ScanPendingRefusal(f.ctxB, f.eng, f.artifact, pendingRow), "no override: scan pending")

	w := httptest.NewRecorder()
	assert.False(t, adapter.WriteQuarantineRefusal(f.ctxA, w, f.eng, f.artifact, pendingRow))
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Empty(t, w.Header().Get("Retry-After"))
}

func TestScanPendingRefusal_OnScanErrorModes_Only503UnderQuarantine(t *testing.T) {
	for mode, want := range map[policy.ScanErrorMode]int{
		policy.ScanErrorModeQuarantine: http.StatusServiceUnavailable,
		policy.ScanErrorModeBlock:      http.StatusForbidden,
		policy.ScanErrorModeFailOpen:   http.StatusForbidden,
	} {
		eng := policy.NewEngine(policy.EngineConfig{OnScanError: mode}, nil)
		w := httptest.NewRecorder()
		pending := adapter.WriteQuarantineRefusal(context.Background(), w, eng, "npm:x:1.0.0", pendingRow)
		assert.Equal(t, want, w.Code, mode)
		assert.Equal(t, want == http.StatusServiceUnavailable, pending, mode)
	}
}

func TestCachedRefusalReason_Pending_ReturnsScanPending(t *testing.T) {
	assert.Equal(t, "scan pending (cached)", adapter.CachedRefusalReason(true))
	assert.Equal(t, "quarantined (cached)", adapter.CachedRefusalReason(false))
}

func TestRefuseCachedHit_ScanPending_Returns503AndAuditsReason(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	w := httptest.NewRecorder()
	adapter.RefuseCachedHit(w, httptest.NewRequest(http.MethodGet, "/x", nil), db, nil, "npm:x:1.0.0", pendingRow)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	var reason string
	require.NoError(t, db.Get(&reason, `SELECT reason FROM audit_log WHERE event_type = ? AND artifact_id = ?`,
		string(model.EventBlocked), "npm:x:1.0.0"))
	assert.Equal(t, adapter.CachedRefusalScanPending, reason)
}

func TestRefuseHardQuarantine_SoftQuarantine_ReturnsFalseWithoutAudit(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	now := time.Now().UTC()
	_, err = db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES ('npm:soft:1.0.0', 'npm', 'soft', '1.0.0', '', '', 0, ?, ?, '')`, now, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES ('npm:soft:1.0.0', 'QUARANTINED', ?, ?)`, softMalicious, now)
	require.NoError(t, err)
	w := httptest.NewRecorder()
	assert.False(t, adapter.RefuseHardQuarantine(w, httptest.NewRequest(http.MethodGet, "/x", nil), db, "npm:soft:1.0.0"))
	var n int
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM audit_log WHERE artifact_id = 'npm:soft:1.0.0'`))
	assert.Zero(t, n)
}
