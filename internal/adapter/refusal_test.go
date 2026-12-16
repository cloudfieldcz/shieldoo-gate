package adapter_test

import (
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
	adapter.WriteQuarantineRefusal(w, eng, "npm:x:1.0.0",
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
	adapter.WriteQuarantineRefusal(w, nil, "npm:x:1.0.0",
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
		adapter.WriteQuarantineRefusal(w, nil, "npm:x:1.0.0", st)
		assert.Equal(t, http.StatusForbidden, w.Code, "%s / %s", st.Status, st.QuarantineReason)
		assert.Empty(t, w.Header().Get("Retry-After"))
		assert.Contains(t, w.Body.String(), "quarantined")
	}
}
