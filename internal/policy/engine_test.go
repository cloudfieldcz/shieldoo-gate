package policy_test

import (
	"context"
	"errors"
	"testing"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func defaultEngineConfig() policy.EngineConfig {
	return policy.EngineConfig{
		Mode:                policy.PolicyModeStrict,
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
		MinimumConfidence:   0.5,
	}
}

func pypiArtifact(name, version string) scanner.Artifact {
	return scanner.Artifact{
		ID:        "pypi:" + name + ":" + version,
		Ecosystem: scanner.EcosystemPyPI,
		Name:      name,
		Version:   version,
	}
}

func suspiciousResult(scannerID string, severity scanner.Severity) scanner.ScanResult {
	return scanner.ScanResult{
		ScannerID:  scannerID,
		Verdict:    scanner.VerdictSuspicious,
		Confidence: 0.9,
		Findings: []scanner.Finding{
			{Severity: severity, Category: "test-finding", Description: "test"},
		},
	}
}

// --- Existing tests (backward compat with strict mode) ---

func TestPolicyEngine_MaliciousVerdict_ReturnsBlock(t *testing.T) {
	engine := policy.NewEngine(defaultEngineConfig(), nil)
	results := []scanner.ScanResult{
		{ScannerID: "guarddog", Verdict: scanner.VerdictMalicious, Confidence: 0.9},
	}
	result := engine.Evaluate(context.Background(), pypiArtifact("evil-pkg", "1.0.0"), results)
	assert.Equal(t, policy.ActionBlock, result.Action)
}

func TestPolicyEngine_SuspiciousVerdict_ReturnsQuarantine(t *testing.T) {
	engine := policy.NewEngine(defaultEngineConfig(), nil)
	results := []scanner.ScanResult{
		{ScannerID: "osv", Verdict: scanner.VerdictSuspicious, Confidence: 0.8,
			Findings: []scanner.Finding{{Severity: scanner.SeverityMedium, Category: "CVE"}}},
	}
	result := engine.Evaluate(context.Background(), pypiArtifact("sketchy-pkg", "1.0.0"), results)
	assert.Equal(t, policy.ActionQuarantine, result.Action)
}

func TestPolicyEngine_CleanVerdict_ReturnsAllow(t *testing.T) {
	engine := policy.NewEngine(defaultEngineConfig(), nil)
	results := []scanner.ScanResult{
		{ScannerID: "trivy", Verdict: scanner.VerdictClean, Confidence: 0.95},
	}
	result := engine.Evaluate(context.Background(), pypiArtifact("requests", "2.31.0"), results)
	assert.Equal(t, policy.ActionAllow, result.Action)
}

func TestPolicyEngine_AllowlistOverride_AllowsMalicious(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Allowlist = []string{"pypi:litellm:==1.82.6"}
	engine := policy.NewEngine(cfg, nil)

	results := []scanner.ScanResult{
		{ScannerID: "guarddog", Verdict: scanner.VerdictMalicious, Confidence: 0.99},
	}
	result := engine.Evaluate(context.Background(), pypiArtifact("litellm", "1.82.6"), results)
	assert.Equal(t, policy.ActionAllow, result.Action)
	assert.Contains(t, result.Reason, "allowlist")
}

func TestPolicyEngine_AllowlistNoMatch_StillBlocks(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Allowlist = []string{"pypi:litellm:==1.82.6"}
	engine := policy.NewEngine(cfg, nil)

	results := []scanner.ScanResult{
		{ScannerID: "guarddog", Verdict: scanner.VerdictMalicious, Confidence: 0.99},
	}
	// Different version — not allowlisted.
	result := engine.Evaluate(context.Background(), pypiArtifact("litellm", "1.82.5"), results)
	assert.Equal(t, policy.ActionBlock, result.Action)
}

func TestParseAllowlistEntry_ValidEntry(t *testing.T) {
	entry, err := policy.ParseAllowlistEntry("pypi:litellm:==1.82.6")
	require.NoError(t, err)
	assert.Equal(t, "pypi", entry.Ecosystem)
	assert.Equal(t, "litellm", entry.Name)
	assert.Equal(t, "1.82.6", entry.Version)
}

// PyPI distributes the same package under two name forms — `strawberry-graphql`
// (PEP 503 canonical, used in the simple index) and `strawberry_graphql`
// (PEP 427 wheel filename). Both must parse to the canonical name so they
// match the artifact's stored name regardless of which form the admin typed.
func TestParseAllowlistEntry_PyPINormalizesEitherSpelling(t *testing.T) {
	hyphen, err := policy.ParseAllowlistEntry("pypi:strawberry-graphql:==0.263.0")
	require.NoError(t, err)
	underscore, err := policy.ParseAllowlistEntry("pypi:strawberry_graphql:==0.263.0")
	require.NoError(t, err)

	assert.Equal(t, "strawberry-graphql", hyphen.Name)
	assert.Equal(t, "strawberry-graphql", underscore.Name)
	assert.Equal(t, hyphen, underscore)
}

// --- evaluateSuspicious mode tests ---

func TestEvaluateSuspicious_StrictMode_AlwaysQuarantine(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Mode = policy.PolicyModeStrict
	engine := policy.NewEngine(cfg, nil)

	results := []scanner.ScanResult{suspiciousResult("osv", scanner.SeverityMedium)}
	result := engine.Evaluate(context.Background(), pypiArtifact("qs", "6.11.0"), results)
	assert.Equal(t, policy.ActionQuarantine, result.Action)
	assert.Contains(t, result.Reason, "strict mode")
}

func TestEvaluateSuspicious_PermissiveMode_MediumSeverity_AllowWithWarning(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Mode = policy.PolicyModePermissive
	engine := policy.NewEngine(cfg, nil)

	results := []scanner.ScanResult{suspiciousResult("osv", scanner.SeverityMedium)}
	result := engine.Evaluate(context.Background(), pypiArtifact("qs", "6.11.0"), results)
	assert.Equal(t, policy.ActionAllowWithWarning, result.Action)
	assert.Contains(t, result.Reason, "permissive mode")
}

func TestEvaluateSuspicious_PermissiveMode_HighSeverity_Quarantine(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Mode = policy.PolicyModePermissive
	engine := policy.NewEngine(cfg, nil)

	results := []scanner.ScanResult{suspiciousResult("osv", scanner.SeverityHigh)}
	result := engine.Evaluate(context.Background(), pypiArtifact("bad-pkg", "1.0.0"), results)
	assert.Equal(t, policy.ActionQuarantine, result.Action)
	assert.Contains(t, result.Reason, "permissive mode")
}

func TestEvaluateSuspicious_BalancedMode_HighSeverity_Quarantine(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Mode = policy.PolicyModeBalanced
	engine := policy.NewEngine(cfg, nil)

	results := []scanner.ScanResult{suspiciousResult("osv", scanner.SeverityHigh)}
	result := engine.Evaluate(context.Background(), pypiArtifact("bad-pkg", "1.0.0"), results)
	assert.Equal(t, policy.ActionQuarantine, result.Action)
	assert.Contains(t, result.Reason, "balanced mode")
}

func TestEvaluateSuspicious_BalancedMode_AITriageDisabled_FallbackQuarantine(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Mode = policy.PolicyModeBalanced
	cfg.AITriage = config.AITriageConfig{Enabled: false}
	engine := policy.NewEngine(cfg, nil)

	results := []scanner.ScanResult{suspiciousResult("osv", scanner.SeverityMedium)}
	result := engine.Evaluate(context.Background(), pypiArtifact("qs", "6.11.0"), results)
	assert.Equal(t, policy.ActionQuarantine, result.Action)
	assert.Contains(t, result.Reason, "degraded")
}

func TestEvaluateSuspicious_NoFindings_FallbackQuarantine(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Mode = policy.PolicyModePermissive
	engine := policy.NewEngine(cfg, nil)

	// SUSPICIOUS without findings — anomaly
	results := []scanner.ScanResult{
		{ScannerID: "osv", Verdict: scanner.VerdictSuspicious, Confidence: 0.9},
	}
	result := engine.Evaluate(context.Background(), pypiArtifact("weird", "1.0.0"), results)
	assert.Equal(t, policy.ActionQuarantine, result.Action)
	assert.Contains(t, result.Reason, "anomaly")
}

// --- Threat-feed invariant across ALL modes ---

func TestThreatFeedMalicious_AlwaysBlocked_StrictMode(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Mode = policy.PolicyModeStrict
	engine := policy.NewEngine(cfg, nil)

	results := []scanner.ScanResult{
		{ScannerID: "builtin-threat-feed", Verdict: scanner.VerdictMalicious, Confidence: 1.0},
	}
	result := engine.Evaluate(context.Background(), pypiArtifact("evil", "1.0.0"), results)
	assert.Equal(t, policy.ActionBlock, result.Action)
}

func TestThreatFeedMalicious_AlwaysBlocked_BalancedMode(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Mode = policy.PolicyModeBalanced
	engine := policy.NewEngine(cfg, nil)

	results := []scanner.ScanResult{
		{ScannerID: "builtin-threat-feed", Verdict: scanner.VerdictMalicious, Confidence: 1.0},
	}
	result := engine.Evaluate(context.Background(), pypiArtifact("evil", "1.0.0"), results)
	assert.Equal(t, policy.ActionBlock, result.Action)
}

func TestThreatFeedMalicious_AlwaysBlocked_PermissiveMode(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Mode = policy.PolicyModePermissive
	engine := policy.NewEngine(cfg, nil)

	results := []scanner.ScanResult{
		{ScannerID: "builtin-threat-feed", Verdict: scanner.VerdictMalicious, Confidence: 1.0},
	}
	result := engine.Evaluate(context.Background(), pypiArtifact("evil", "1.0.0"), results)
	assert.Equal(t, policy.ActionBlock, result.Action)
}

// --- Behavioral scanner floor across modes ---

func TestBehavioralScanner_AlwaysQuarantined_PermissiveMode(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Mode = policy.PolicyModePermissive
	engine := policy.NewEngine(cfg, nil)

	// behavioral scanner MEDIUM → effective HIGH → QUARANTINE even in permissive
	results := []scanner.ScanResult{suspiciousResult("ai-scanner", scanner.SeverityMedium)}
	result := engine.Evaluate(context.Background(), pypiArtifact("inquire", "1.1.0"), results)
	assert.Equal(t, policy.ActionQuarantine, result.Action)
}

func TestBehavioralScanner_AlwaysQuarantined_BalancedMode(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Mode = policy.PolicyModeBalanced
	engine := policy.NewEngine(cfg, nil)

	results := []scanner.ScanResult{suspiciousResult("guarddog", scanner.SeverityMedium)}
	result := engine.Evaluate(context.Background(), pypiArtifact("evil-pkg", "1.0.0"), results)
	assert.Equal(t, policy.ActionQuarantine, result.Action)
}

func TestPermissiveMode_LowSeverity_AllowWithWarning(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Mode = policy.PolicyModePermissive
	engine := policy.NewEngine(cfg, nil)

	results := []scanner.ScanResult{suspiciousResult("osv", scanner.SeverityLow)}
	result := engine.Evaluate(context.Background(), pypiArtifact("pkg", "1.0.0"), results)
	assert.Equal(t, policy.ActionAllowWithWarning, result.Action)
}

func requiredErroredReport() scanner.ScanReport {
	return scanner.ScanReport{
		Expected: []string{"guarddog"},
		Errored: map[string]*scanner.ScanError{
			"guarddog": scanner.NewScanError(scanner.ErrKindOverload, errors.New("scanner overloaded")),
		},
	}
}

func TestPolicyEngine_RequiredScannerError_QuarantineModeReturnsRetryLater(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.OnScanError = policy.ScanErrorModeQuarantine
	cfg.ScannerCriticality = map[string]scanner.Criticality{"guarddog": scanner.CriticalityRequired}
	engine := policy.NewEngine(cfg, nil)

	result := engine.EvaluateReport(context.Background(), pypiArtifact("pkg", "1.0.0"), requiredErroredReport())

	assert.Equal(t, policy.ActionRetryLater, result.Action)
	assert.Len(t, result.ScanUnavailable, 1)
	assert.Equal(t, "guarddog", result.ScanUnavailable[0].Scanner)
	assert.Equal(t, "overload", result.ScanUnavailable[0].Kind)
	assert.Equal(t, "retry_later", result.ScanUnavailable[0].Mode)
}

func TestPolicyEngine_RequiredScannerError_BlockModeReturnsBlock(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.OnScanError = policy.ScanErrorModeBlock
	cfg.ScannerCriticality = map[string]scanner.Criticality{"guarddog": scanner.CriticalityRequired}
	engine := policy.NewEngine(cfg, nil)

	result := engine.EvaluateReport(context.Background(), pypiArtifact("pkg", "1.0.0"), requiredErroredReport())

	assert.Equal(t, policy.ActionBlock, result.Action)
	assert.Contains(t, result.Reason, "required scanner unavailable")
	require.Len(t, result.ScanUnavailable, 1)
	assert.Equal(t, "block", result.ScanUnavailable[0].Mode)
}

func TestPolicyEngine_RequiredScannerError_FailOpenModeAllowsClean(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.OnScanError = policy.ScanErrorModeFailOpen
	cfg.ScannerCriticality = map[string]scanner.Criticality{"guarddog": scanner.CriticalityRequired}
	engine := policy.NewEngine(cfg, nil)

	result := engine.EvaluateReport(context.Background(), pypiArtifact("pkg", "1.0.0"), requiredErroredReport())

	assert.Equal(t, policy.ActionAllow, result.Action)
	assert.Len(t, result.ScanUnavailable, 1)
	assert.Equal(t, "fail_open", result.ScanUnavailable[0].Mode)
}

func TestPolicyEngine_AllowlistBypassesRequiredScannerError(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Allowlist = []string{"pypi:pkg:==1.0.0"}
	cfg.OnScanError = policy.ScanErrorModeQuarantine
	cfg.ScannerCriticality = map[string]scanner.Criticality{"guarddog": scanner.CriticalityRequired}
	engine := policy.NewEngine(cfg, nil)

	result := engine.EvaluateReport(context.Background(), pypiArtifact("pkg", "1.0.0"), requiredErroredReport())

	assert.Equal(t, policy.ActionAllow, result.Action)
	assert.Empty(t, result.ScanUnavailable)
}

func TestPolicyEngine_BestEffortScannerErrorStillAllowsClean(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.OnScanError = policy.ScanErrorModeQuarantine
	cfg.ScannerCriticality = map[string]scanner.Criticality{"guarddog": scanner.CriticalityBestEffort}
	engine := policy.NewEngine(cfg, nil)

	result := engine.EvaluateReport(context.Background(), pypiArtifact("pkg", "1.0.0"), requiredErroredReport())

	assert.Equal(t, policy.ActionAllow, result.Action)
}

// terminalErroredReport models the PROD incident: version-diff is REQUIRED and
// returns a terminal error because the artifact is permanently too large to diff
// (opencv-contrib-python 4.10.0.84, ~68 MB wheel / ~150 MB sdist vs a 50 MB cap).
func terminalErroredReport() scanner.ScanReport {
	return scanner.ScanReport{
		Expected: []string{"version-diff"},
		Errored: map[string]*scanner.ScanError{
			"version-diff": scanner.NewScanError(scanner.ErrKindTerminal, errors.New("version-diff: artifact exceeds max size")),
		},
	}
}

// A terminal error is permanent for this artifact — retrying can never clear it.
// Mapping it to retry_later (HTTP 503 + Retry-After) told clients to come back
// for a verdict that was structurally predetermined, so pip retried forever and
// re-downloaded + re-scanned the artifact on every attempt. It must fail closed
// as a definitive block instead.
func TestPolicyEngine_RequiredScannerTerminalError_QuarantineModeReturnsBlock(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.OnScanError = policy.ScanErrorModeQuarantine
	cfg.ScannerCriticality = map[string]scanner.Criticality{"version-diff": scanner.CriticalityRequired}
	engine := policy.NewEngine(cfg, nil)

	result := engine.EvaluateReport(context.Background(), pypiArtifact("opencv-contrib-python", "4.10.0.84"), terminalErroredReport())

	assert.Equal(t, policy.ActionBlock, result.Action)
	assert.Contains(t, result.Reason, "required scanner unavailable")
	require.Len(t, result.ScanUnavailable, 1)
	assert.Equal(t, "version-diff", result.ScanUnavailable[0].Scanner)
	assert.Equal(t, "terminal", result.ScanUnavailable[0].Kind)
	// The recorded mode must reflect the action actually applied, not the
	// configured quarantine default — the audit trail has to show "block".
	assert.Equal(t, "block", result.ScanUnavailable[0].Mode)
}

// The default OnScanError value ("") also means quarantine, so an unset
// policy.on_scan_error (exactly the PROD config) must block too.
func TestPolicyEngine_RequiredScannerTerminalError_UnsetModeReturnsBlock(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.OnScanError = ""
	cfg.ScannerCriticality = map[string]scanner.Criticality{"version-diff": scanner.CriticalityRequired}
	engine := policy.NewEngine(cfg, nil)

	result := engine.EvaluateReport(context.Background(), pypiArtifact("opencv-contrib-python", "4.10.0.84"), terminalErroredReport())

	assert.Equal(t, policy.ActionBlock, result.Action)
}

// fail_open stays an explicit operator escape hatch: terminal must not override it.
func TestPolicyEngine_RequiredScannerTerminalError_FailOpenModeStillAllows(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.OnScanError = policy.ScanErrorModeFailOpen
	cfg.ScannerCriticality = map[string]scanner.Criticality{"version-diff": scanner.CriticalityRequired}
	engine := policy.NewEngine(cfg, nil)

	result := engine.EvaluateReport(context.Background(), pypiArtifact("opencv-contrib-python", "4.10.0.84"), terminalErroredReport())

	assert.Equal(t, policy.ActionAllow, result.Action)
	require.Len(t, result.ScanUnavailable, 1)
	assert.Equal(t, "fail_open", result.ScanUnavailable[0].Mode)
}

// Throttled and retryable errors DO clear on their own, so they must keep
// mapping to retry_later. This pins the fix to terminal only.
func TestPolicyEngine_RequiredScannerThrottledError_QuarantineModeStillReturnsRetryLater(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.OnScanError = policy.ScanErrorModeQuarantine
	cfg.ScannerCriticality = map[string]scanner.Criticality{"version-diff": scanner.CriticalityRequired}
	engine := policy.NewEngine(cfg, nil)

	report := scanner.ScanReport{
		Expected: []string{"version-diff"},
		Errored: map[string]*scanner.ScanError{
			"version-diff": scanner.NewScanError(scanner.ErrKindThrottled, errors.New("version-diff: rate-limited")),
		},
	}
	result := engine.EvaluateReport(context.Background(), pypiArtifact("pkg", "1.0.0"), report)

	assert.Equal(t, policy.ActionRetryLater, result.Action)
	require.Len(t, result.ScanUnavailable, 1)
	assert.Equal(t, "throttled", result.ScanUnavailable[0].Kind)
	assert.Equal(t, "retry_later", result.ScanUnavailable[0].Mode)
}

// A terminal failure alongside a merely retryable one is still permanent: the
// artifact can never pass, so block wins over retry_later.
func TestPolicyEngine_TerminalAndRetryableErrors_QuarantineModeReturnsBlock(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.OnScanError = policy.ScanErrorModeQuarantine
	cfg.ScannerCriticality = map[string]scanner.Criticality{
		"version-diff": scanner.CriticalityRequired,
		"guarddog":     scanner.CriticalityRequired,
	}
	engine := policy.NewEngine(cfg, nil)

	report := scanner.ScanReport{
		Expected: []string{"version-diff", "guarddog"},
		Errored: map[string]*scanner.ScanError{
			"version-diff": scanner.NewScanError(scanner.ErrKindTerminal, errors.New("version-diff: artifact exceeds max size")),
			"guarddog":     scanner.NewScanError(scanner.ErrKindOverload, errors.New("scanner overloaded")),
		},
	}
	result := engine.EvaluateReport(context.Background(), pypiArtifact("opencv-contrib-python", "4.10.0.84"), report)

	assert.Equal(t, policy.ActionBlock, result.Action)
	require.Len(t, result.ScanUnavailable, 2)
}

// A terminal error from a BEST-EFFORT scanner must still degrade to fail-open —
// the block escalation applies only to required scanners.
func TestPolicyEngine_BestEffortTerminalError_StillAllowsClean(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.OnScanError = policy.ScanErrorModeQuarantine
	cfg.ScannerCriticality = map[string]scanner.Criticality{"version-diff": scanner.CriticalityBestEffort}
	engine := policy.NewEngine(cfg, nil)

	result := engine.EvaluateReport(context.Background(), pypiArtifact("opencv-contrib-python", "4.10.0.84"), terminalErroredReport())

	assert.Equal(t, policy.ActionAllow, result.Action)
	assert.Empty(t, result.ScanUnavailable)
}

// NuGet package ids are case-insensitive: an allowlist entry and an artifact
// that differ only in case must match, including a namespaced `nuget__<index>`
// ecosystem.
func TestPolicyEngine_AllowlistNuGetMixedCase_AllowsMalicious(t *testing.T) {
	cases := []struct {
		name  string
		entry string
		eco   scanner.Ecosystem
		pkg   string
	}{
		{"entry lower, artifact mixed", "nuget:newtonsoft.json:==13.0.3", scanner.EcosystemNuGet, "Newtonsoft.Json"},
		{"entry mixed, artifact lower", "nuget:Newtonsoft.Json:==13.0.3", scanner.EcosystemNuGet, "newtonsoft.json"},
		{"namespaced index", "nuget__corp:Corp.Lib:==13.0.3", scanner.Ecosystem("nuget__corp"), "CORP.LIB"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := defaultEngineConfig()
			cfg.Allowlist = []string{tc.entry}
			engine := policy.NewEngine(cfg, nil)
			art := scanner.Artifact{ID: "x", Ecosystem: tc.eco, Name: tc.pkg, Version: "13.0.3"}
			results := []scanner.ScanResult{{ScannerID: "guarddog", Verdict: scanner.VerdictMalicious, Confidence: 0.99}}
			result := engine.Evaluate(context.Background(), art, results)
			assert.Equal(t, policy.ActionAllow, result.Action)
		})
	}
}

// PyPI names are PEP 503 normalised on both sides: an artifact carrying the
// wheel spelling still matches an entry written in the canonical form.
func TestPolicyEngine_AllowlistPyPIWheelSpelling_AllowsMalicious(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Allowlist = []string{"pypi:strawberry-graphql:==0.263.0"}
	engine := policy.NewEngine(cfg, nil)
	results := []scanner.ScanResult{{ScannerID: "guarddog", Verdict: scanner.VerdictMalicious, Confidence: 0.99}}
	result := engine.Evaluate(context.Background(), pypiArtifact("Strawberry_GraphQL", "0.263.0"), results)
	assert.Equal(t, policy.ActionAllow, result.Action)
}

// Canonicalisation must not widen npm matching: npm names are case-sensitive.
func TestPolicyEngine_AllowlistNpmDifferentCase_StillBlocks(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Allowlist = []string{"npm:lodash:==4.17.21"}
	engine := policy.NewEngine(cfg, nil)
	art := scanner.Artifact{ID: "x", Ecosystem: scanner.EcosystemNPM, Name: "LoDash", Version: "4.17.21"}
	results := []scanner.ScanResult{{ScannerID: "guarddog", Verdict: scanner.VerdictMalicious, Confidence: 0.99}}
	result := engine.Evaluate(context.Background(), art, results)
	assert.Equal(t, policy.ActionBlock, result.Action)
}

func TestParseAllowlistEntry_NonASCIINuGetName_ReturnsError(t *testing.T) {
	_, err := policy.ParseAllowlistEntry("nuget:Kestrel.Lib:==1.0.0")
	assert.Error(t, err)
	_, err = policy.ParseAllowlistEntry("pypi:réquests")
	assert.Error(t, err)
}

// Refs #406: an allowlist entry with a mixed-case NuGet pre-release version
// matches the canonical (lowercase) artifact version.
func TestPolicyEngine_AllowlistNuGetVersionCasing_AllowsMalicious(t *testing.T) {
	cfg := defaultEngineConfig()
	cfg.Allowlist = []string{"nuget:Foo.Lib:==2.0.0-RC1"}
	engine := policy.NewEngine(cfg, nil)
	art := scanner.Artifact{ID: "x", Ecosystem: scanner.EcosystemNuGet, Name: "foo.lib", Version: "2.0.0-rc1"}
	results := []scanner.ScanResult{{ScannerID: "guarddog", Verdict: scanner.VerdictMalicious, Confidence: 0.99}}
	assert.Equal(t, policy.ActionAllow, engine.Evaluate(context.Background(), art, results).Action)
}
