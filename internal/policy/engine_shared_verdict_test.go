package policy_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

func maliciousFrom(scannerID string) scanner.ScanReport {
	return scanner.ScanReport{Results: []scanner.ScanResult{{
		ScannerID: scannerID, Verdict: scanner.VerdictMalicious, Confidence: 1,
		Findings: []scanner.Finding{{Severity: scanner.SeverityCritical, Description: "bad"}},
	}}, Errored: map[string]*scanner.ScanError{}}
}

func TestEngine_EvaluateReport_ScannerBlock_BaseReasonIsSoft(t *testing.T) {
	eng := policy.NewEngine(defaultEngineConfig(), nil)
	r := eng.EvaluateReport(context.Background(), pypiArtifact("evil", "1.0"), maliciousFrom("guarddog"))
	assert.Equal(t, policy.ActionBlock, r.BaseAction)
	assert.True(t, strings.HasPrefix(r.BaseReason, model.SoftQuarantinePrefix), r.BaseReason)
	assert.False(t, model.IsHardQuarantine(r.BaseReason))
}

func TestEngine_EvaluateReport_ThreatFeedBlock_BaseReasonIsHard(t *testing.T) {
	eng := policy.NewEngine(defaultEngineConfig(), nil)
	r := eng.EvaluateReport(context.Background(), pypiArtifact("evil", "1.0"), maliciousFrom("builtin-threat-feed"))
	assert.Equal(t, policy.ActionBlock, r.BaseAction)
	assert.True(t, model.IsHardQuarantine(r.BaseReason), r.BaseReason)
	assert.True(t, strings.HasPrefix(r.BaseReason, model.HardQuarantinePrefixThreatFeed), r.BaseReason)
}

func TestEngine_EvaluateReport_CleanScan_BaseIsAllow(t *testing.T) {
	eng := policy.NewEngine(defaultEngineConfig(), nil)
	r := eng.EvaluateReport(context.Background(), pypiArtifact("ok", "1.0"), scanner.ScanReport{Errored: map[string]*scanner.ScanError{}})
	assert.Equal(t, policy.ActionAllow, r.BaseAction)
	assert.Equal(t, policy.ActionAllow, r.Action)
}

func TestEngine_EvaluateReport_ScannerOutage_BaseIsRetryLater(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.ScannerCriticality = map[string]scanner.Criticality{"guarddog": scanner.CriticalityRequired}
	eng := policy.NewEngine(cfg, nil)
	report := scanner.ScanReport{Errored: map[string]*scanner.ScanError{"guarddog": {Kind: scanner.ErrKindRetryable}}}
	r := eng.EvaluateReport(context.Background(), pypiArtifact("x", "1.0"), report)
	assert.Equal(t, policy.ActionRetryLater, r.BaseAction)
	assert.Equal(t, model.ScanUnavailableReason, r.BaseReason)
}

// licenseProjectCtx creates a project with an override license policy that
// blocks the given license.
func licenseProjectCtx(t *testing.T, db *config.GateDB, label, blockedJSON string) context.Context {
	t.Helper()
	id := insertTestProject(t, db, label)
	_, err := db.Exec(`INSERT INTO project_license_policy
		(project_id, mode, blocked_json, warned_json, allowed_json, unknown_action, updated_at, updated_by)
		VALUES (?, 'override', ?, '[]', '[]', 'allow', ?, 'test')`, id, blockedJSON, time.Now().UTC())
	require.NoError(t, err)
	return project.WithContext(context.Background(), &project.Project{ID: id, Label: label})
}

func TestEngine_EvaluateReport_StrictProjectLicense_BaseUsesGlobalPolicy(t *testing.T) {
	eng, db, _ := newLicenseEngine(t, nil, nil, "")
	ctxB := licenseProjectCtx(t, db, "strict", `["GPL-3.0-only"]`)
	report := scanner.ScanReport{Results: []scanner.ScanResult{{
		ScannerID: "trivy", Verdict: scanner.VerdictClean, Confidence: 1, Licenses: []string{"GPL-3.0-only"},
	}}, Errored: map[string]*scanner.ScanError{}}

	r := eng.EvaluateReport(ctxB, pypiArtifact("gpl", "1.0"), report)
	assert.Equal(t, policy.ActionBlock, r.Action, "the strict project is blocked")
	assert.Equal(t, policy.ActionAllow, r.BaseAction, "shared verdict uses the global license policy")
}

func TestEngine_EvaluateReport_GlobalLicenseBlock_BaseReasonIsSoftLicense(t *testing.T) {
	eng, _, _ := newLicenseEngine(t, []string{"GPL-3.0-only"}, nil, "")
	report := scanner.ScanReport{Results: []scanner.ScanResult{{
		ScannerID: "trivy", Verdict: scanner.VerdictClean, Confidence: 1, Licenses: []string{"GPL-3.0-only"},
	}}, Errored: map[string]*scanner.ScanError{}}
	r := eng.EvaluateReport(context.Background(), pypiArtifact("gpl", "1.0"), report)
	assert.Equal(t, policy.ActionBlock, r.BaseAction)
	assert.True(t, model.IsLicenseQuarantine(r.BaseReason), r.BaseReason)
	assert.False(t, model.IsHardQuarantine(r.BaseReason))
}

func TestEngine_EvaluateReport_MaliciousAndLicenseBlock_BaseReasonIsScanner(t *testing.T) {
	eng, _, _ := newLicenseEngine(t, []string{"GPL-3.0-only"}, nil, "")
	report := maliciousFrom("guarddog")
	report.Results = append(report.Results, scanner.ScanResult{ScannerID: "trivy", Verdict: scanner.VerdictClean, Confidence: 1, Licenses: []string{"GPL-3.0-only"}})
	r := eng.EvaluateReport(context.Background(), pypiArtifact("both", "1.0"), report)
	assert.Equal(t, policy.ActionBlock, r.BaseAction)
	assert.False(t, model.IsLicenseQuarantine(r.BaseReason), "a scanner block must not hide behind a license reason: %s", r.BaseReason)
}
