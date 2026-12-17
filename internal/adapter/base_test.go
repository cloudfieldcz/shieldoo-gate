package adapter_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// ---------------------------------------------------------------------------
// ValidatePackageName
// ---------------------------------------------------------------------------

func TestValidatePackageName_Valid(t *testing.T) {
	names := []string{"requests", "my-package", "my_package", "pkg.util", "MyPkg123"}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, adapter.ValidatePackageName(name))
		})
	}
}

func TestValidatePackageName_Invalid(t *testing.T) {
	names := []string{"../etc/passwd", "pkg/../bad", "pkg;rm -rf", ""}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, adapter.ValidatePackageName(name))
		})
	}
}

// ---------------------------------------------------------------------------
// ValidateVersion
// ---------------------------------------------------------------------------

func TestValidateVersion_Valid(t *testing.T) {
	versions := []string{"1.0.0", "2.31.0", "1.0.0-beta.1", "0.1.17"}
	for _, v := range versions {
		t.Run(v, func(t *testing.T) {
			assert.NoError(t, adapter.ValidateVersion(v))
		})
	}
}

func TestValidateVersion_Invalid(t *testing.T) {
	versions := []string{"../bad", "1.0;cmd", ""}
	for _, v := range versions {
		t.Run(v, func(t *testing.T) {
			assert.Error(t, adapter.ValidateVersion(v))
		})
	}
}

// ---------------------------------------------------------------------------
// WriteJSONError
// ---------------------------------------------------------------------------

func TestWriteJSONError_WritesStatusAndBody(t *testing.T) {
	w := httptest.NewRecorder()
	resp := adapter.ErrorResponse{
		Error:    "blocked",
		Artifact: "pypi:requests:2.28.0",
		Reason:   "malicious package",
	}
	adapter.WriteJSONError(w, http.StatusForbidden, resp)

	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))

	var got adapter.ErrorResponse
	require.NoError(t, json.NewDecoder(w.Body).Decode(&got))
	assert.Equal(t, "blocked", got.Error)
	assert.Equal(t, "malicious package", got.Reason)
}

// ---------------------------------------------------------------------------
// WriteAuditLog
// ---------------------------------------------------------------------------

func TestWriteAuditLog_InsertsRow(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	entry := model.AuditEntry{
		Timestamp:  time.Now().UTC(),
		EventType:  model.EventServed,
		ArtifactID: "pypi:requests:2.28.0",
		ClientIP:   "127.0.0.1",
		UserAgent:  "pip/23.0",
	}
	require.NoError(t, adapter.WriteAuditLog(db, entry))

	var count int
	require.NoError(t, db.Get(&count, `SELECT COUNT(*) FROM audit_log`))
	assert.Equal(t, 1, count)
}

func TestWriteAuditLog_SetsTimestampIfZero(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	entry := model.AuditEntry{
		EventType:  model.EventBlocked,
		ArtifactID: "npm:lodash:4.17.21",
	}
	require.NoError(t, adapter.WriteAuditLog(db, entry))

	var count int
	require.NoError(t, db.Get(&count, `SELECT COUNT(*) FROM audit_log WHERE ts IS NOT NULL`))
	assert.Equal(t, 1, count)
}

// ---------------------------------------------------------------------------
// InsertArtifact + GetArtifactStatus
// ---------------------------------------------------------------------------

func TestInsertArtifact_ThenGetStatus(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	art := model.Artifact{
		Ecosystem:      "pypi",
		Name:           "requests",
		Version:        "2.28.0",
		UpstreamURL:    "https://example.com/requests-2.28.0.tar.gz",
		SHA256:         "abc123",
		SizeBytes:      12345,
		CachedAt:       now,
		LastAccessedAt: now,
		StoragePath:    "/cache/pypi/requests/2.28.0/requests-2.28.0.tar.gz",
	}
	status := model.ArtifactStatus{
		ArtifactID: art.ID(),
		Status:     model.StatusClean,
	}

	require.NoError(t, adapter.InsertArtifact(db, art.ID(), art, status))

	got, err := adapter.GetArtifactStatus(db, art.ID())
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, model.StatusClean, got.Status)
}

func TestGetArtifactStatus_NotFound_ReturnsNilNil(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	got, err := adapter.GetArtifactStatus(db, "pypi:nonexistent:1.0.0")
	assert.NoError(t, err)
	assert.Nil(t, got)
}

func TestInsertArtifact_UpperCaseSoftPrefix_IsHardAndNotOverwritten(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	art := model.Artifact{Ecosystem: "pypi", Name: "evil", Version: "1.0", SHA256: "abc", CachedAt: now, LastAccessedAt: now}
	reason := "SOFT QUARANTINE: verdict MALICIOUS meets block threshold"
	require.True(t, model.IsHardQuarantine(reason))
	require.NoError(t, adapter.InsertArtifact(db, art.ID(), art, model.ArtifactStatus{
		ArtifactID: art.ID(), Status: model.StatusQuarantined, QuarantineReason: reason, QuarantinedAt: &now}))

	require.NoError(t, adapter.InsertArtifact(db, art.ID(), art, model.ArtifactStatus{ArtifactID: art.ID(), Status: model.StatusClean}))

	var status, got string
	require.NoError(t, db.QueryRow(`SELECT status, quarantine_reason FROM artifact_status WHERE artifact_id = ?`, art.ID()).Scan(&status, &got))
	assert.Equal(t, string(model.StatusQuarantined), status)
	assert.Equal(t, reason, got)
}

// A fresh fetch writes a new status, so the scheduler's failure count
// starts again at zero.
func TestInsertArtifact_FreshStatus_ResetsRescanAttempts(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	art := model.Artifact{Ecosystem: "pypi", Name: "pkg", Version: "1.0", SHA256: "abc", CachedAt: now, LastAccessedAt: now}
	require.NoError(t, adapter.InsertArtifact(db, art.ID(), art, model.ArtifactStatus{ArtifactID: art.ID(), Status: model.StatusPendingScan}))
	_, err = db.Exec(`UPDATE artifact_status SET rescan_attempts = 7 WHERE artifact_id = ?`, art.ID())
	require.NoError(t, err)

	require.NoError(t, adapter.InsertArtifact(db, art.ID(), art, model.ArtifactStatus{ArtifactID: art.ID(), Status: model.StatusPendingScan}))

	var attempts int
	require.NoError(t, db.Get(&attempts, `SELECT rescan_attempts FROM artifact_status WHERE artifact_id = ?`, art.ID()))
	assert.Equal(t, 0, attempts)
}

// ---------------------------------------------------------------------------
// InsertScanResults
// ---------------------------------------------------------------------------

func TestInsertScanResults_InsertsRows(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	art := model.Artifact{
		Ecosystem:      "pypi",
		Name:           "requests",
		Version:        "2.28.0",
		UpstreamURL:    "https://example.com/requests-2.28.0.tar.gz",
		SHA256:         "abc123",
		SizeBytes:      12345,
		CachedAt:       now,
		LastAccessedAt: now,
		StoragePath:    "/cache/pypi/requests/2.28.0/requests-2.28.0.tar.gz",
	}
	status := model.ArtifactStatus{
		ArtifactID: art.ID(),
		Status:     model.StatusClean,
	}
	require.NoError(t, adapter.InsertArtifact(db, art.ID(), art, status))

	results := []scanner.ScanResult{
		{
			Verdict:    scanner.VerdictClean,
			Confidence: 0.95,
			ScannerID:  "trivy",
			ScannedAt:  now,
		},
	}
	require.NoError(t, adapter.InsertScanResults(db, art.ID(), results))

	var count int
	require.NoError(t, db.Get(&count, `SELECT COUNT(*) FROM scan_results WHERE artifact_id = ?`, art.ID()))
	assert.Equal(t, 1, count)
}

func TestInsertScanResults_MultipleResults_Transactional(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	art := model.Artifact{
		Ecosystem:      "pypi",
		Name:           "flask",
		Version:        "2.3.0",
		UpstreamURL:    "https://example.com/flask-2.3.0.tar.gz",
		SHA256:         "def456",
		SizeBytes:      54321,
		CachedAt:       now,
		LastAccessedAt: now,
		StoragePath:    "/cache/pypi/flask/2.3.0/flask-2.3.0.tar.gz",
	}
	status := model.ArtifactStatus{
		ArtifactID: art.ID(),
		Status:     model.StatusClean,
	}
	require.NoError(t, adapter.InsertArtifact(db, art.ID(), art, status))

	results := []scanner.ScanResult{
		{
			Verdict:    scanner.VerdictClean,
			Confidence: 0.90,
			ScannerID:  "trivy",
			ScannedAt:  now,
			Duration:   2 * time.Second,
		},
		{
			Verdict:    scanner.VerdictClean,
			Confidence: 0.85,
			ScannerID:  "guarddog",
			ScannedAt:  now,
			Duration:   3 * time.Second,
			Findings:   []scanner.Finding{{Category: "test-rule", Severity: scanner.SeverityLow, Description: "test finding"}},
		},
	}
	require.NoError(t, adapter.InsertScanResults(db, art.ID(), results))

	var count int
	require.NoError(t, db.Get(&count, `SELECT COUNT(*) FROM scan_results WHERE artifact_id = ?`, art.ID()))
	assert.Equal(t, 2, count)

	// Verify findings JSON was stored correctly for the second result.
	var findingsJSON string
	require.NoError(t, db.Get(&findingsJSON,
		`SELECT findings_json FROM scan_results WHERE artifact_id = ? AND scanner_name = 'guarddog'`, art.ID()))
	assert.Contains(t, findingsJSON, "test-rule")
}

func TestInsertArtifact_WithExplicitID(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	art := model.Artifact{
		Ecosystem:      "pypi",
		Name:           "cffi",
		Version:        "2.0.0",
		Filename:       "cffi-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
		UpstreamURL:    "https://example.com/cffi-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
		SHA256:         "abc123",
		SizeBytes:      12345,
		CachedAt:       now,
		LastAccessedAt: now,
		StoragePath:    "/cache/pypi/cffi/2.0.0/cffi-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
	}
	explicitID := "pypi:cffi:2.0.0:cffi-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl"
	status := model.ArtifactStatus{
		ArtifactID: explicitID,
		Status:     model.StatusClean,
	}

	require.NoError(t, adapter.InsertArtifact(db, explicitID, art, status))

	got, err := adapter.GetArtifactStatus(db, explicitID)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, model.StatusClean, got.Status)
}

func TestInsertScanResults_EmptySlice_NoError(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	// Empty results should succeed (commit an empty transaction).
	require.NoError(t, adapter.InsertScanResults(db, "pypi:foo:1.0.0", nil))
}

// ---------------------------------------------------------------------------
// PersistTyposquatBlock
// ---------------------------------------------------------------------------

func TestPersistTyposquatBlock_AlwaysStoresPlaceholderVersion(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	adapter.ResetTyposquatPersistDedup()

	now := time.Now().UTC().Truncate(time.Second)
	result := scanner.ScanResult{
		ScannerID:  "builtin-typosquat",
		Verdict:    scanner.VerdictSuspicious,
		Confidence: 0.85,
		ScannedAt:  now,
		Findings: []scanner.Finding{{
			Category:    "edit-distance",
			Severity:    scanner.SeverityHigh,
			Description: "lodsah is similar to lodash",
		}},
	}

	artifactID := "npm:lodsah:" + adapter.TyposquatPlaceholderVersion
	require.NoError(t, adapter.PersistTyposquatBlock(db, artifactID, scanner.EcosystemNPM, "lodsah", result, now))

	// artifacts row exists with placeholder version (always "*", regardless of caller)
	var version, name string
	require.NoError(t, db.QueryRow(`SELECT version, name FROM artifacts WHERE id = ?`, artifactID).Scan(&version, &name))
	assert.Equal(t, adapter.TyposquatPlaceholderVersion, version)
	assert.Equal(t, "lodsah", name)

	// status is QUARANTINED with a typosquat reason
	status, err := adapter.GetArtifactStatus(db, artifactID)
	require.NoError(t, err)
	require.NotNil(t, status)
	assert.Equal(t, model.StatusQuarantined, status.Status)
	assert.Contains(t, status.QuarantineReason, "typosquat")
	assert.Contains(t, status.QuarantineReason, "lodash")

	// scan_results row recorded with typosquat scanner ID
	var scannerName string
	require.NoError(t, db.QueryRow(`SELECT scanner_name FROM scan_results WHERE artifact_id = ?`, artifactID).Scan(&scannerName))
	assert.Equal(t, "builtin-typosquat", scannerName)
}

func TestPersistTyposquatBlock_RepeatedCalls_DedupedWithinWindow(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	adapter.ResetTyposquatPersistDedup()
	// 1-hour window: the second call within the test window must be deduped.
	adapter.SetTyposquatPersistDedupWindow(time.Hour)
	t.Cleanup(func() { adapter.SetTyposquatPersistDedupWindow(5 * time.Minute) })

	now := time.Now().UTC().Truncate(time.Second)
	result := scanner.ScanResult{
		ScannerID:  "builtin-typosquat",
		Verdict:    scanner.VerdictSuspicious,
		Confidence: 0.85,
		ScannedAt:  now,
		Findings: []scanner.Finding{{
			Category:    "edit-distance",
			Severity:    scanner.SeverityHigh,
			Description: "lodsah is similar to lodash",
		}},
	}

	artifactID := "npm:lodsah:" + adapter.TyposquatPlaceholderVersion
	require.NoError(t, adapter.PersistTyposquatBlock(db, artifactID, scanner.EcosystemNPM, "lodsah", result, now))
	require.NoError(t, adapter.PersistTyposquatBlock(db, artifactID, scanner.EcosystemNPM, "lodsah", result, now))
	require.NoError(t, adapter.PersistTyposquatBlock(db, artifactID, scanner.EcosystemNPM, "lodsah", result, now))

	// Single artifacts row.
	var artifactCount int
	require.NoError(t, db.Get(&artifactCount, `SELECT COUNT(*) FROM artifacts WHERE id = ?`, artifactID))
	assert.Equal(t, 1, artifactCount)

	// Only one scan_results row — the repeated calls must be deduped at the
	// producer to bound DB write growth under typosquat-name flooding.
	var scanCount int
	require.NoError(t, db.Get(&scanCount, `SELECT COUNT(*) FROM scan_results WHERE artifact_id = ?`, artifactID))
	assert.Equal(t, 1, scanCount)
}

func TestPersistTyposquatBlock_RepeatedCalls_AfterWindow_PersistAgain(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	adapter.ResetTyposquatPersistDedup()
	// Sub-millisecond window: by the time the second call runs the window has expired.
	adapter.SetTyposquatPersistDedupWindow(1 * time.Nanosecond)
	t.Cleanup(func() { adapter.SetTyposquatPersistDedupWindow(5 * time.Minute) })

	now := time.Now().UTC().Truncate(time.Second)
	result := scanner.ScanResult{
		ScannerID:  "builtin-typosquat",
		Verdict:    scanner.VerdictSuspicious,
		Confidence: 0.85,
		ScannedAt:  now,
		Findings: []scanner.Finding{{
			Category:    "edit-distance",
			Severity:    scanner.SeverityHigh,
			Description: "lodsah is similar to lodash",
		}},
	}

	artifactID := "npm:lodsah:" + adapter.TyposquatPlaceholderVersion
	require.NoError(t, adapter.PersistTyposquatBlock(db, artifactID, scanner.EcosystemNPM, "lodsah", result, now))
	time.Sleep(2 * time.Nanosecond)
	require.NoError(t, adapter.PersistTyposquatBlock(db, artifactID, scanner.EcosystemNPM, "lodsah", result, now))

	// Two scan_results rows expected — the dedup window expired between calls.
	var scanCount int
	require.NoError(t, db.Get(&scanCount, `SELECT COUNT(*) FROM scan_results WHERE artifact_id = ?`, artifactID))
	assert.Equal(t, 2, scanCount)
}

func TestPersistTyposquatBlock_NameOver128Chars_ReturnsError(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	adapter.ResetTyposquatPersistDedup()

	now := time.Now().UTC().Truncate(time.Second)
	result := scanner.ScanResult{
		ScannerID:  "builtin-typosquat",
		Verdict:    scanner.VerdictSuspicious,
		Confidence: 0.85,
		ScannedAt:  now,
	}

	// 129 chars — over the cap.
	longName := ""
	for i := 0; i < 129; i++ {
		longName += "a"
	}
	artifactID := "npm:" + longName + ":" + adapter.TyposquatPlaceholderVersion
	err = adapter.PersistTyposquatBlock(db, artifactID, scanner.EcosystemNPM, longName, result, now)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "name too long")

	// No artifact row inserted.
	var count int
	require.NoError(t, db.Get(&count, `SELECT COUNT(*) FROM artifacts WHERE id = ?`, artifactID))
	assert.Equal(t, 0, count)
}

// TestNewProxyHTTPClient_EnablesHTTP2 pins the HTTP/2 invariant.
//
// Without ForceAttemptHTTP2, Go's http.Transport silently disables HTTP/2 when
// a custom DialContext is provided — the regression that caused every Docker
// Hub pull to fail with 403 (Cloudflare's WAF on auth.docker.io rejects Go's
// HTTP/1.1 fingerprint). If this test starts failing, double-check the
// transport setup before "fixing" the test.
func TestNewProxyHTTPClient_EnablesHTTP2(t *testing.T) {
	t.Parallel()

	var proto string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto = r.Proto
		w.WriteHeader(http.StatusOK)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	c := adapter.NewProxyHTTPClient(5 * time.Second)
	tr := c.Transport.(*http.Transport)
	// Trust the httptest server's self-signed cert.
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig

	resp, err := c.Get(srv.URL)
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, "HTTP/2.0", proto, "NewProxyHTTPClient must negotiate HTTP/2 — Cloudflare-fronted upstreams (auth.docker.io) reject Go's HTTP/1.1 client with 403")
}

// ---------------------------------------------------------------------------
// WriteSBOMForResults
// ---------------------------------------------------------------------------

// captureSBOMWriter records the arguments of the last Write call so tests can
// assert the SBOM refresh path forwarded the correct licenses.
type captureSBOMWriter struct {
	called     bool
	artifactID string
	format     string
	raw        []byte
	licenses   []string
	err        error
}

func (c *captureSBOMWriter) Write(_ context.Context, artifactID, format string, raw []byte, licenses []string) error {
	c.called = true
	c.artifactID = artifactID
	c.format = format
	c.raw = raw
	c.licenses = licenses
	return c.err
}

func TestWriteSBOMForResults_ForwardsSBOMAndLicenses(t *testing.T) {
	w := &captureSBOMWriter{}
	adapter.SetSBOMWriter(w)
	t.Cleanup(func() { adapter.SetSBOMWriter(nil) })

	results := []scanner.ScanResult{{
		ScannerID:   "trivy",
		SBOMContent: []byte(`{"bomFormat":"CycloneDX"}`),
		SBOMFormat:  "cyclonedx-json",
		Licenses:    []string{"LGPL-3.0-only"},
	}}

	err := adapter.WriteSBOMForResults(context.Background(), "nuget:hangfire.core:1.8.23", results)
	require.NoError(t, err)
	assert.True(t, w.called, "writer must be invoked when a result carries SBOM content")
	assert.Equal(t, "nuget:hangfire.core:1.8.23", w.artifactID)
	assert.Equal(t, "cyclonedx-json", w.format)
	assert.Equal(t, []string{"LGPL-3.0-only"}, w.licenses)
}

func TestWriteSBOMForResults_NoSBOMContent_NoOp(t *testing.T) {
	w := &captureSBOMWriter{}
	adapter.SetSBOMWriter(w)
	t.Cleanup(func() { adapter.SetSBOMWriter(nil) })

	results := []scanner.ScanResult{{ScannerID: "trivy", Licenses: []string{"MIT"}}}
	err := adapter.WriteSBOMForResults(context.Background(), "pypi:x:1", results)
	require.NoError(t, err)
	assert.False(t, w.called, "no SBOM content means nothing to persist")
}

func TestWriteSBOMForResults_NilWriter_NoOp(t *testing.T) {
	adapter.SetSBOMWriter(nil)
	results := []scanner.ScanResult{{SBOMContent: []byte("x"), SBOMFormat: "cyclonedx-json"}}
	err := adapter.WriteSBOMForResults(context.Background(), "pypi:x:1", results)
	require.NoError(t, err, "no configured writer must be a silent no-op")
}

func TestDetachedAuditContext_CancelledParent_KeepsProjectAndStaysAlive(t *testing.T) {
	parent, cancel := context.WithCancel(project.WithContext(context.Background(), &project.Project{ID: 42, Label: "team-a"}))
	ctx, auditCancel := adapter.DetachedAuditContext(parent, 5*time.Second)
	defer auditCancel()
	cancel()

	require.NoError(t, ctx.Err(), "audit context must not inherit parent cancellation")
	p := project.FromContext(ctx)
	require.NotNil(t, p, "audit context must carry the request project")
	assert.Equal(t, int64(42), p.ID)
	_, hasDeadline := ctx.Deadline()
	assert.True(t, hasDeadline, "audit context must have its own timeout")
}
