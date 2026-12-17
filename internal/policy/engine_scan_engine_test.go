package policy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

func engineErroredReport() scanner.ScanReport {
	return scanner.ScanReport{
		Expected: []string{scanner.EngineScannerName},
		Errored: map[string]*scanner.ScanError{
			scanner.EngineScannerName: scanner.NewScanError(scanner.ErrKindTerminal, errors.New("unmapped ecosystem")),
		},
	}
}

// The scan engine's own pseudo-scanner is always required: an artifact whose
// ecosystem the engine could not map fails closed even when the operator
// declared no scanner required.
func TestPolicyEngine_ScanEngineError_NoRequiredScannersConfigured_ReturnsBlock(t *testing.T) {
	for _, mode := range []policy.ScanErrorMode{"", policy.ScanErrorModeQuarantine, policy.ScanErrorModeBlock} {
		t.Run(string(mode), func(t *testing.T) {
			cfg := defaultEngineConfig()
			cfg.OnScanError = mode
			cfg.ScannerCriticality = nil
			engine := policy.NewEngine(cfg, nil)

			result := engine.EvaluateReport(context.Background(), pypiArtifact("pkg", "1.0.0"), engineErroredReport())

			assert.Equal(t, policy.ActionBlock, result.Action)
			require.Len(t, result.ScanUnavailable, 1)
			assert.Equal(t, scanner.EngineScannerName, result.ScanUnavailable[0].Scanner)
			assert.Equal(t, "terminal", result.ScanUnavailable[0].Kind)
		})
	}
}

// fail_open stays the explicit operator escape hatch, and is audited.
func TestPolicyEngine_ScanEngineError_FailOpenMode_AllowsWithScanUnavailable(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.OnScanError = policy.ScanErrorModeFailOpen
	engine := policy.NewEngine(cfg, nil)

	result := engine.EvaluateReport(context.Background(), pypiArtifact("pkg", "1.0.0"), engineErroredReport())

	assert.Equal(t, policy.ActionAllow, result.Action)
	require.Len(t, result.ScanUnavailable, 1)
	assert.Equal(t, "fail_open", result.ScanUnavailable[0].Mode)
}
