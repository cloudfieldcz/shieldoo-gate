package component_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// statusScanner returns a fixed finding set and a fixed per-scanner status map, the
// shape ManifestScanInvoker hands to ScanService.Run.
type statusScanner struct {
	findings []*component.ScanFinding
	status   map[string]string
	complete map[string]bool
}

var _ component.ScannerInvoker = (*statusScanner)(nil)

func (s *statusScanner) Scan(context.Context, *component.ScanRun, []byte) (*component.ScanResult, error) {
	return &component.ScanResult{Findings: s.findings, ScannerStatus: s.status, CompleteFindings: s.complete}, nil
}

func detected(cve, pkg, version, severity, detectedBy string) *component.ScanFinding {
	f := finding(cve, pkg, version, severity)
	f.DetectedBy = detectedBy
	return f
}

// sbomWith builds a minimal CycloneDX body listing the given name@version npm packages.
func sbomWith(pkgs ...string) []byte {
	body := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`
	for i, p := range pkgs {
		var name, version string
		for j := len(p) - 1; j >= 0; j-- {
			if p[j] == '@' {
				name, version = p[:j], p[j+1:]
				break
			}
		}
		if i > 0 {
			body += ","
		}
		body += fmt.Sprintf(`{"type":"library","name":%q,"version":%q,"purl":"pkg:npm/%s@%s"}`, name, version, name, version)
	}
	return []byte(body + `]}`)
}

// pendingRunWithSBOM inserts a pending scan_run for componentID whose blob holds body.
func pendingRunWithSBOM(t *testing.T, db *config.GateDB, blobs *memBlobStore, componentID int64, body []byte) int64 {
	t.Helper()
	sum := sha256.Sum256(body)
	sha := hex.EncodeToString(sum[:])
	path := "sboms/degraded/" + sha + ".json"
	require.NoError(t, blobs.PutBlob(context.Background(), path, body))
	res, err := db.Exec(
		`INSERT INTO scan_runs
		   (component_id, trigger, status, sbom_blob_path, sbom_size_bytes, sbom_format,
		    sbom_sha256, started_at, scanner_status, critical_count, high_count,
		    medium_count, low_count, new_critical_count, new_high_count, component_count)
		 VALUES (?, 'upload', 'pending', ?, ?, 'cyclonedx-json', ?,
		         datetime('now'), '', 0, 0, 0, 0, 0, 0, 0)`,
		componentID, path, len(body), sha)
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

func newComponent(t *testing.T, db *config.GateDB, name string) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (1, ?, 'npm', 1)`, name)
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

// runWith runs one scan of body with the given scanner output and returns the run.
func runWith(t *testing.T, db *config.GateDB, blobs *memBlobStore, audit *recordingAudit, componentID int64, body []byte, sc *statusScanner) *component.ScanRun {
	t.Helper()
	ctx := context.Background()
	store := component.NewStore(db)
	svc := component.NewScanService(component.ScanServiceConfig{}, component.ScanServiceDeps{
		DB: db, Store: store, Blob: blobs, Audit: audit, Scanner: sc,
		DeltaFunc: component.DeltaFunc(store),
	})
	runID := pendingRunWithSBOM(t, db, blobs, componentID, body)
	require.NoError(t, svc.Run(ctx, runID))
	run, err := store.GetScanRun(ctx, runID)
	require.NoError(t, err)
	require.Equal(t, component.StatusDone, run.Status)
	return run
}

func cvesOf(t *testing.T, db *config.GateDB, runID int64) map[string]*component.ScanFinding {
	t.Helper()
	rows, err := component.NewStore(db).FindingsByRun(context.Background(), runID)
	require.NoError(t, err)
	out := map[string]*component.ScanFinding{}
	for _, f := range rows {
		out[f.CVEID] = f
	}
	return out
}

var bothOK = map[string]string{"osv": "ok", "trivy": "ok"}

// A best-effort scanner outage must never make findings look resolved: the degraded
// run keeps the findings that scanner reported last time, so the current state (counts,
// Active tab) does not drop them, and the next healthy run does not re-alert them as new.
func TestScanServiceRun_ScannerError_CarriesForwardItsPreviousFindings(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")
	body := sbomWith("lodash@4.17.20", "minimist@1.2.0")

	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{
		detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv"]`),
		detected("CVE-B", "minimist", "1.2.0", component.SeverityHigh, `["trivy"]`),
	}})

	audit.entries = nil
	degraded := runWith(t, db, blobs, audit, compID, body, &statusScanner{
		status: map[string]string{"osv": "error", "trivy": "ok"},
		findings: []*component.ScanFinding{
			detected("CVE-B", "minimist", "1.2.0", component.SeverityHigh, `["trivy"]`),
		},
	})
	got := cvesOf(t, db, degraded.ID)
	require.Contains(t, got, "CVE-A", "OSV failed: its previous finding must be carried forward, not resolved")
	assert.Equal(t, component.SeverityCritical, got["CVE-A"].Severity)
	assert.Equal(t, int64(1), degraded.CriticalCount)
	assert.Equal(t, int64(1), degraded.HighCount)
	assert.Zero(t, degraded.NewCriticalCount)
	assert.Empty(t, audit.entries)

	// Healthy again: nothing is new, so no spurious scan.new_critical / --fail-on trip.
	healthy := runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{
		detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv"]`),
		detected("CVE-B", "minimist", "1.2.0", component.SeverityHigh, `["trivy"]`),
	}})
	assert.Zero(t, healthy.NewCriticalCount, "recovery after an outage must not re-alert known findings")
	assert.Zero(t, healthy.NewHighCount)
	assert.Empty(t, audit.entries)
}

// Two outages in a row: the carried-forward finding keeps its attribution, so the second
// degraded run carries it again.
func TestScanServiceRun_ConsecutiveTimeouts_KeepCarryingForward(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")
	body := sbomWith("lodash@4.17.20")

	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{
		detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv"]`),
	}})
	timeout := map[string]string{"osv": "timeout", "trivy": "ok"}
	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: timeout})
	second := runWith(t, db, blobs, audit, compID, body, &statusScanner{status: timeout})
	assert.Contains(t, cvesOf(t, db, second.ID), "CVE-A")
	assert.Equal(t, int64(1), second.CriticalCount)
}

// OSV timed out before hydrating the record: the finding is back at INFO with a
// placeholder summary. The previous run's known severity is kept.
func TestScanServiceRun_ScannerTimeoutUnknownSeverity_KeepsPreviousSeverity(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")
	body := sbomWith("lodash@4.17.20")

	first := detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv"]`)
	first.Summary = "prototype pollution"
	first.CVSSScore = 9.8
	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{first}})

	placeholder := detected("CVE-A", "lodash", "4.17.20", "INFO", `["osv"]`)
	placeholder.Summary = "severity unknown: the OSV record fetch timed out"
	degraded := runWith(t, db, blobs, audit, compID, body, &statusScanner{
		status:   map[string]string{"osv": "timeout", "trivy": "ok"},
		findings: []*component.ScanFinding{placeholder},
	})
	got := cvesOf(t, db, degraded.ID)
	require.Contains(t, got, "CVE-A")
	assert.Equal(t, component.SeverityCritical, got["CVE-A"].Severity)
	assert.InDelta(t, 9.8, got["CVE-A"].CVSSScore, 0.001)
	assert.Equal(t, "prototype pollution", got["CVE-A"].Summary)
	assert.Equal(t, int64(1), degraded.CriticalCount)
}

// With every scanner healthy a missing finding really is resolved.
func TestScanServiceRun_ScannerOK_DroppedFindingIsResolved(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")
	body := sbomWith("lodash@4.17.20")

	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{
		detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv"]`),
	}})
	second := runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK})
	assert.Empty(t, cvesOf(t, db, second.ID))
	assert.Zero(t, second.CriticalCount)
}

// A finding attributed only to a healthy scanner is not carried forward.
func TestScanServiceRun_OtherScannerError_HealthyScannersFindingResolves(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")
	body := sbomWith("minimist@1.2.0")

	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{
		detected("CVE-B", "minimist", "1.2.0", component.SeverityHigh, `["trivy"]`),
	}})
	second := runWith(t, db, blobs, audit, compID, body, &statusScanner{status: map[string]string{"osv": "error", "trivy": "ok"}})
	assert.Empty(t, cvesOf(t, db, second.ID))
}

// A new SBOM that no longer carries the package (or carries another version) does not
// inherit the old finding: the scanner outage does not resurrect removed packages.
func TestScanServiceRun_ScannerError_PackageGoneFromSBOM_NotCarried(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")

	runWith(t, db, blobs, audit, compID, sbomWith("lodash@4.17.20", "minimist@1.2.0"), &statusScanner{status: bothOK, findings: []*component.ScanFinding{
		detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv"]`),
		detected("CVE-B", "minimist", "1.2.0", component.SeverityHigh, `["osv"]`),
	}})
	degraded := runWith(t, db, blobs, audit, compID, sbomWith("lodash@4.17.21", "minimist@1.2.0", "express@4.0.0"),
		&statusScanner{status: map[string]string{"osv": "error", "trivy": "ok"}})
	got := cvesOf(t, db, degraded.ID)
	assert.NotContains(t, got, "CVE-A", "lodash was bumped: the old finding does not apply")
	assert.Contains(t, got, "CVE-B", "minimist is unchanged: its finding is carried forward")
}

// The whole engine failing (ScannerInvoker error) carries forward every previous finding.
func TestScanServiceRun_EngineError_CarriesForwardEverything(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")
	body := sbomWith("lodash@4.17.20")

	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{
		detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv"]`),
	}})
	second := runWith(t, db, blobs, audit, compID, body, &statusScanner{status: map[string]string{"engine": "error: boom"}})
	assert.Contains(t, cvesOf(t, db, second.ID), "CVE-A")
}

// A carried-forward finding goes through the active ignores like any other.
func TestScanServiceRun_ScannerError_CarriedFindingHonoursIgnores(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")
	body := sbomWith("lodash@4.17.20")

	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{
		detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv"]`),
	}})
	_, err := component.NewStore(db).CreateIgnore(context.Background(), &component.Ignore{
		ComponentID: compID, CVEID: "CVE-A", PackageName: "lodash",
		Reason: "not reachable", CreatedByEmail: "ops@example.com",
	})
	require.NoError(t, err)
	second := runWith(t, db, blobs, audit, compID, body, &statusScanner{status: map[string]string{"osv": "error", "trivy": "ok"}})
	got := cvesOf(t, db, second.ID)
	require.Contains(t, got, "CVE-A")
	assert.True(t, got["CVE-A"].IsSuppressed)
	assert.Zero(t, second.CriticalCount)
}

// #426 I1: OSV queried every package and only failed to fetch some records. Its
// finding set is complete, so a finding it no longer reports is resolved; a
// finding it still reports at the INFO placeholder keeps its known severity.
func TestScanServiceRun_HydrationOnlyError_MissingFindingResolves(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")
	body := sbomWith("lodash@4.17.20", "minimist@1.2.0")

	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{
		detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv"]`),
		detected("CVE-B", "minimist", "1.2.0", component.SeverityHigh, `["osv"]`),
	}})
	placeholder := detected("CVE-B", "minimist", "1.2.0", "INFO", `["osv"]`)
	placeholder.Summary = "severity unknown: the OSV record could not be fetched"
	second := runWith(t, db, blobs, audit, compID, body, &statusScanner{
		status:   map[string]string{"osv": "error", "trivy": "ok"},
		complete: map[string]bool{"osv": true},
		findings: []*component.ScanFinding{placeholder},
	})
	got := cvesOf(t, db, second.ID)
	assert.NotContains(t, got, "CVE-A", "a complete finding set: the withdrawn advisory is resolved, not carried")
	require.Contains(t, got, "CVE-B")
	assert.Equal(t, component.SeverityHigh, got["CVE-B"].Severity, "the known severity is still kept")
	assert.Empty(t, got["CVE-B"].Summary, "the placeholder never sits next to a known severity")
}

// A carried finding is not sticky: the first healthy run that no longer reports it
// resolves it, without a NEW alert.
func TestScanServiceRun_RecoveryWithoutCVE_CarriedFindingResolves(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")
	body := sbomWith("lodash@4.17.20")

	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{
		detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv"]`),
	}})
	degraded := runWith(t, db, blobs, audit, compID, body, &statusScanner{status: map[string]string{"osv": "timeout", "trivy": "ok"}})
	require.Contains(t, cvesOf(t, db, degraded.ID), "CVE-A")

	audit.entries = nil
	healthy := runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK})
	assert.Empty(t, cvesOf(t, db, healthy.ID))
	assert.Zero(t, healthy.CriticalCount)
	assert.Zero(t, healthy.NewCriticalCount)
	assert.Empty(t, audit.entries)
}

// A finding both scanners reported, where the one that still reports nothing failed:
// carried, with both scanners kept in detected_by.
func TestScanServiceRun_MultiScannerFinding_OneFailed_Carried(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")
	body := sbomWith("lodash@4.17.20")

	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{
		detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv","trivy"]`),
	}})
	second := runWith(t, db, blobs, audit, compID, body, &statusScanner{status: map[string]string{"osv": "ok", "trivy": "error"}})
	got := cvesOf(t, db, second.ID)
	require.Contains(t, got, "CVE-A", "trivy failed: its share of the finding is not resolved")
	assert.Equal(t, `["osv","trivy"]`, got["CVE-A"].DetectedBy)
}

// The healthy scanner reports the finding at a real, lower severity while the scanner
// that scored it higher is down. Decision (documented): keep the higher severity until
// the degraded scanner answers again, as the max rule would with it up.
func TestScanServiceRun_HealthyScannerLowerSeverity_KeepsHigherWhileDegraded(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")
	body := sbomWith("lodash@4.17.20")

	prev := detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv","trivy"]`)
	prev.Summary = "osv summary"
	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{prev}})
	cur := detected("CVE-A", "lodash", "4.17.20", component.SeverityHigh, `["trivy"]`)
	cur.Summary = "trivy summary"
	second := runWith(t, db, blobs, audit, compID, body, &statusScanner{
		status:   map[string]string{"osv": "error", "trivy": "ok"},
		findings: []*component.ScanFinding{cur},
	})
	got := cvesOf(t, db, second.ID)
	require.Contains(t, got, "CVE-A")
	assert.Equal(t, component.SeverityCritical, got["CVE-A"].Severity)
	assert.Equal(t, "osv summary", got["CVE-A"].Summary)
	assert.Equal(t, `["osv","trivy"]`, got["CVE-A"].DetectedBy)
	assert.Equal(t, int64(1), second.CriticalCount)
	assert.Zero(t, second.HighCount)
}

// #426: a scanner whose finding set is complete (OSV error from one unfetchable record)
// still scored this finding. Its real, lower severity wins; only an unknown-severity
// placeholder is replaced. Otherwise one permanent 404 would pin an old CRITICAL forever.
func TestScanServiceRun_CompleteScannerRealLowerSeverity_NotRaised(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	audit := &recordingAudit{}
	compID := newComponent(t, db, "app")
	body := sbomWith("lodash@4.17.20")

	prev := detected("CVE-A", "lodash", "4.17.20", component.SeverityCritical, `["osv"]`)
	prev.CVSSScore = 9.8
	runWith(t, db, blobs, audit, compID, body, &statusScanner{status: bothOK, findings: []*component.ScanFinding{prev}})
	cur := detected("CVE-A", "lodash", "4.17.20", component.SeverityHigh, `["osv"]`)
	cur.Summary = "rescored"
	cur.CVSSScore = 7.5
	second := runWith(t, db, blobs, audit, compID, body, &statusScanner{
		status:   map[string]string{"osv": "error", "trivy": "ok"},
		complete: map[string]bool{"osv": true},
		findings: []*component.ScanFinding{cur},
	})
	got := cvesOf(t, db, second.ID)
	require.Contains(t, got, "CVE-A")
	assert.Equal(t, component.SeverityHigh, got["CVE-A"].Severity, "the complete scanner's real score wins")
	assert.InDelta(t, 7.5, got["CVE-A"].CVSSScore, 0.001)
	assert.Equal(t, "rescored", got["CVE-A"].Summary)
	assert.Zero(t, second.CriticalCount)
}
