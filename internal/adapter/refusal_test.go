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
