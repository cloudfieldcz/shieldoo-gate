package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// --- test helpers ---

// setupTestDB creates an in-memory SQLite database with migrations applied.
func setupTestDB(t *testing.T) *config.GateDB {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}

// insertTestArtifact inserts a test artifact and status into the database.
// sha256 should match the actual file content that the stub cache returns.
func insertTestArtifact(t *testing.T, db *config.GateDB, id, ecosystem, name, version string, status model.Status, rescanDueAt *time.Time) {
	t.Helper()
	insertTestArtifactWithSHA(t, db, id, ecosystem, name, version, status, rescanDueAt, testContentSHA256)
}

// insertTestArtifactWithSHA inserts a test artifact with a specific SHA256.
func insertTestArtifactWithSHA(t *testing.T, db *config.GateDB, id, ecosystem, name, version string, status model.Status, rescanDueAt *time.Time, sha256 string) {
	t.Helper()
	now := time.Now().UTC()
	_, err := db.Exec(
		`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		 VALUES (?, ?, ?, ?, '', ?, 100, ?, ?, '')`,
		id, ecosystem, name, version, sha256, now, now,
	)
	require.NoError(t, err)

	_, err = db.Exec(
		`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, rescan_due_at)
		 VALUES (?, ?, '', ?)`,
		id, string(status), rescanDueAt,
	)
	require.NoError(t, err)
}

// getArtifactStatus reads the current status of an artifact from the DB.
func getArtifactStatus(t *testing.T, db *config.GateDB, artifactID string) model.ArtifactStatus {
	t.Helper()
	var s model.ArtifactStatus
	err := db.Get(&s,
		`SELECT artifact_id, status, quarantine_reason, quarantined_at, released_at, rescan_due_at, last_scan_id
		 FROM artifact_status WHERE artifact_id = ?`, artifactID)
	require.NoError(t, err)
	return s
}

// stubCacheStore is a simple test CacheStore that maps artifact IDs to paths.
type stubCacheStore struct {
	paths map[string]string
}

func (c *stubCacheStore) Get(_ context.Context, artifactID string) (string, error) {
	if p, ok := c.paths[artifactID]; ok {
		return p, nil
	}
	return "", cache.ErrNotFound
}
func (c *stubCacheStore) Put(_ context.Context, _ scanner.Artifact, _ string) error { return nil }
func (c *stubCacheStore) Delete(_ context.Context, _ string) error                  { return nil }
func (c *stubCacheStore) List(_ context.Context, _ cache.CacheFilter) ([]string, error) {
	return nil, nil
}
func (c *stubCacheStore) Stats(_ context.Context) (cache.CacheStats, error) {
	return cache.CacheStats{}, nil
}

// stubScanner always returns the configured verdict.
type stubScanner struct {
	verdict    scanner.Verdict
	shouldFail bool
	// terminalErr makes the scanner return a permanent, per-artifact failure
	// (the shape version-diff's oversized-artifact size guard produces).
	terminalErr bool
}

func (s *stubScanner) Name() string    { return "stub" }
func (s *stubScanner) Version() string { return "1.0" }
func (s *stubScanner) SupportedEcosystems() []scanner.Ecosystem {
	return []scanner.Ecosystem{scanner.EcosystemPyPI, scanner.EcosystemNPM, scanner.EcosystemNuGet, scanner.EcosystemDocker}
}
func (s *stubScanner) Scan(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
	if s.terminalErr {
		err := scanner.NewScanError(scanner.ErrKindTerminal, errors.New("artifact exceeds max size"))
		return scanner.ScanResult{Verdict: scanner.VerdictClean, ScannerID: "stub", ScannedAt: time.Now(), Error: err}, err
	}
	if s.shouldFail {
		return scanner.ScanResult{}, assert.AnError
	}
	return scanner.ScanResult{
		Verdict:    s.verdict,
		Confidence: 0.9,
		ScannerID:  "stub",
		ScannedAt:  time.Now(),
	}, nil
}
func (s *stubScanner) HealthCheck(_ context.Context) error { return nil }

// testContent is the fixed content written by createTempFile.
const testContent = "test artifact content"

// testContentSHA256 is the SHA256 hex digest of testContent.
// Must match createTempFile content for VerifyCacheIntegrity to pass.
var testContentSHA256 = func() string {
	h := sha256.Sum256([]byte(testContent))
	return hex.EncodeToString(h[:])
}()

// createTempFile creates a temporary file for the test and returns its path.
func createTempFile(t *testing.T) string {
	t.Helper()
	f, err := os.CreateTemp("", "rescan-test-*.tmp")
	require.NoError(t, err)
	_, _ = f.WriteString(testContent)
	f.Close()
	t.Cleanup(func() { os.Remove(f.Name()) })
	return f.Name()
}

// --- tests ---

func TestRescanScheduler_SelectsOnlyPendingScan(t *testing.T) {
	db := setupTestDB(t)

	past := time.Now().UTC().Add(-1 * time.Hour)

	// Insert a CLEAN artifact with rescan_due_at in the past — should NOT be selected.
	insertTestArtifact(t, db, "pypi:clean-pkg:1.0", "pypi", "clean-pkg", "1.0", model.StatusClean, &past)
	// Insert a PENDING_SCAN artifact — should be selected.
	insertTestArtifact(t, db, "pypi:pending-pkg:1.0", "pypi", "pending-pkg", "1.0", model.StatusPendingScan, nil)

	sched := NewRescanScheduler(db, &stubCacheStore{}, nil, nil, config.RescanConfig{
		Enabled:       true,
		Interval:      "1h",
		BatchSize:     10,
		MaxConcurrent: 1,
	})

	ctx := context.Background()
	artifacts, err := sched.selectArtifacts(ctx, "", time.Now().UTC())
	require.NoError(t, err)
	require.Len(t, artifacts, 1)
	assert.Equal(t, "pypi:pending-pkg:1.0", artifacts[0].ID)
}

func TestRescanScheduler_SkipsNonPendingScan(t *testing.T) {
	db := setupTestDB(t)

	past := time.Now().UTC().Add(-1 * time.Hour)

	// None of these should be selected — only PENDING_SCAN is picked up.
	insertTestArtifact(t, db, "pypi:quarantined:1.0", "pypi", "quarantined", "1.0", model.StatusQuarantined, &past)
	insertTestArtifact(t, db, "pypi:clean:1.0", "pypi", "clean", "1.0", model.StatusClean, &past)
	insertTestArtifact(t, db, "pypi:suspicious:1.0", "pypi", "suspicious", "1.0", model.StatusSuspicious, &past)

	sched := NewRescanScheduler(db, &stubCacheStore{}, nil, nil, config.RescanConfig{
		Enabled:       true,
		Interval:      "1h",
		BatchSize:     10,
		MaxConcurrent: 1,
	})

	ctx := context.Background()
	artifacts, err := sched.selectArtifacts(ctx, "", time.Now().UTC())
	require.NoError(t, err)
	assert.Len(t, artifacts, 0)
}

func TestRescanScheduler_FailOpen_ScanError(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)

	insertTestArtifact(t, db, "pypi:pkg:1.0", "pypi", "pkg", "1.0", model.StatusPendingScan, nil)

	cacheStore := &stubCacheStore{paths: map[string]string{"pypi:pkg:1.0": tmpPath}}

	// Scanner that always fails.
	failScanner := &stubScanner{shouldFail: true}
	scanEngine := scanner.NewEngine([]scanner.Scanner{failScanner}, 30*time.Second, 0)
	policyEng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, nil)

	sched := NewRescanScheduler(db, cacheStore, scanEngine, policyEng, config.RescanConfig{
		Enabled:       true,
		Interval:      "1h",
		BatchSize:     10,
		MaxConcurrent: 1,
	})

	// Run rescan. Scanner fails but the engine itself returns fail-open results (VerdictClean with error).
	// The scheduler should detect that scan results contain errors but still process.
	ctx := context.Background()
	sched.runCycle(ctx)

	// Status should be CLEAN (fail-open). The scan engine handles the fail-open
	// by returning VerdictClean results, so the policy engine evaluates them as clean.
	status := getArtifactStatus(t, db, "pypi:pkg:1.0")
	assert.Equal(t, model.StatusClean, status.Status)
	assert.Empty(t, status.QuarantineReason)
}

// A PENDING_SCAN artifact whose required scanner fails permanently (version-diff's
// oversized-artifact size guard) must reach a terminal state instead of being
// rescheduled forever. Before the terminal→block fix the policy engine answered
// retry_later, so the scheduler re-queued the artifact on every cycle for a verdict
// that could never change. It now quarantines with a clear reason, which surfaces in
// the UI and can be cleared with a policy override.
func TestRescanScheduler_RequiredScannerTerminalError_QuarantinesInsteadOfLooping(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)

	const id = "pypi:opencv-contrib-python:4.10.0.84"
	insertTestArtifact(t, db, id, "pypi", "opencv-contrib-python", "4.10.0.84", model.StatusPendingScan, nil)

	cacheStore := &stubCacheStore{paths: map[string]string{id: tmpPath}}

	oversized := &stubScanner{terminalErr: true}
	scanEngine := scanner.NewEngine([]scanner.Scanner{oversized}, 30*time.Second, 0)
	policyEng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
		OnScanError:         policy.ScanErrorModeQuarantine,
		ScannerCriticality:  map[string]scanner.Criticality{"stub": scanner.CriticalityRequired},
	}, nil)

	sched := NewRescanScheduler(db, cacheStore, scanEngine, policyEng, config.RescanConfig{
		Enabled:       true,
		Interval:      "1h",
		BatchSize:     10,
		MaxConcurrent: 1,
	})

	sched.runCycle(context.Background())

	status := getArtifactStatus(t, db, id)
	assert.Equal(t, model.StatusQuarantined, status.Status,
		"a permanently unscannable artifact must not stay PENDING_SCAN and be re-queued forever")
	assert.Contains(t, status.QuarantineReason, "required scanner unavailable")
	assert.Nil(t, status.RescanDueAt, "terminal failure must stop the rescan loop")
}

// A throttled (not terminal) required-scanner failure genuinely clears on its own,
// so the scheduler must keep the artifact pending and reschedule it.
func TestRescanScheduler_RequiredScannerRetryableError_StaysPendingAndReschedules(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)

	const id = "pypi:pkg:1.0"
	insertTestArtifact(t, db, id, "pypi", "pkg", "1.0", model.StatusPendingScan, nil)

	cacheStore := &stubCacheStore{paths: map[string]string{id: tmpPath}}

	scanEngine := scanner.NewEngine([]scanner.Scanner{&stubScanner{shouldFail: true}}, 30*time.Second, 0)
	policyEng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
		OnScanError:         policy.ScanErrorModeQuarantine,
		ScannerCriticality:  map[string]scanner.Criticality{"stub": scanner.CriticalityRequired},
	}, nil)

	sched := NewRescanScheduler(db, cacheStore, scanEngine, policyEng, config.RescanConfig{
		Enabled:       true,
		Interval:      "1h",
		BatchSize:     10,
		MaxConcurrent: 1,
	})

	sched.runCycle(context.Background())

	status := getArtifactStatus(t, db, id)
	assert.Equal(t, model.StatusPendingScan, status.Status)
	assert.NotNil(t, status.RescanDueAt, "a retryable failure must be rescheduled")
}

func TestRescanScheduler_CacheMiss_SkipsArtifact(t *testing.T) {
	db := setupTestDB(t)

	insertTestArtifact(t, db, "pypi:pkg:1.0", "pypi", "pkg", "1.0", model.StatusPendingScan, nil)

	// Empty cache — artifact not found.
	cacheStore := &stubCacheStore{paths: map[string]string{}}
	scanEngine := scanner.NewEngine(nil, 30*time.Second, 0)
	policyEng := policy.NewEngine(policy.EngineConfig{}, nil)

	sched := NewRescanScheduler(db, cacheStore, scanEngine, policyEng, config.RescanConfig{
		Enabled:       true,
		Interval:      "1h",
		BatchSize:     10,
		MaxConcurrent: 1,
	})

	ctx := context.Background()
	sched.runCycle(ctx)

	// Status should remain PENDING_SCAN (not quarantined on cache miss).
	status := getArtifactStatus(t, db, "pypi:pkg:1.0")
	assert.Equal(t, model.StatusPendingScan, status.Status)
	// rescan_due_at is pushed back one interval, so the row is not retried every cycle.
	require.NotNil(t, status.RescanDueAt)
	assert.True(t, status.RescanDueAt.After(time.Now().UTC()))
}

// A row with an empty sha256 (typosquat synthetic row, migration-048 legacy
// stub) vouches for no bytes: whatever the cache holds under its id is not its
// content, so the rescan treats it as a cache miss instead of writing an
// unreleasable hard INTEGRITY quarantine.
func TestRescanScheduler_EmptySHA256_TreatedAsCacheMiss(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)
	insertTestArtifactWithSHA(t, db, "npm:types_ms:0.7.1", "npm", "types_ms", "0.7.1", model.StatusPendingScan, nil, "")
	_, err := db.Exec(`UPDATE artifact_status SET quarantine_reason = 'soft quarantine: legacy' WHERE artifact_id = 'npm:types_ms:0.7.1'`)
	require.NoError(t, err)

	cacheStore := &stubCacheStore{paths: map[string]string{"npm:types_ms:0.7.1": tmpPath}}
	stubScan := &stubScanner{verdict: scanner.VerdictClean}
	sched := NewRescanScheduler(db, cacheStore, scanner.NewEngine([]scanner.Scanner{stubScan}, 30*time.Second, 0),
		policy.NewEngine(policy.EngineConfig{BlockIfVerdict: scanner.VerdictMalicious}, nil),
		config.RescanConfig{Enabled: true, Interval: "1h", BatchSize: 10, MaxConcurrent: 1})
	sched.runCycle(context.Background())

	status := getArtifactStatus(t, db, "npm:types_ms:0.7.1")
	assert.Equal(t, model.StatusPendingScan, status.Status)
	assert.Equal(t, "soft quarantine: legacy", status.QuarantineReason, "no INTEGRITY VIOLATION quarantine")
	require.NotNil(t, status.RescanDueAt, "retried after one interval")
	assert.True(t, status.RescanDueAt.After(time.Now().UTC()))
}

func TestRescanScheduler_ClearsRescanDueAtAfterSuccess(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)

	insertTestArtifact(t, db, "pypi:pkg:1.0", "pypi", "pkg", "1.0", model.StatusPendingScan, nil)

	cacheStore := &stubCacheStore{paths: map[string]string{"pypi:pkg:1.0": tmpPath}}
	stubScan := &stubScanner{verdict: scanner.VerdictClean}
	scanEngine := scanner.NewEngine([]scanner.Scanner{stubScan}, 30*time.Second, 0)
	policyEng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, nil)

	sched := NewRescanScheduler(db, cacheStore, scanEngine, policyEng, config.RescanConfig{
		Enabled:       true,
		Interval:      "1h",
		BatchSize:     10,
		MaxConcurrent: 1,
	})

	ctx := context.Background()
	sched.runCycle(ctx)

	// After successful rescan, status should be CLEAN and rescan_due_at should be NULL
	// (no automatic periodic rescans — only manual rescans are supported).
	status := getArtifactStatus(t, db, "pypi:pkg:1.0")
	assert.Equal(t, model.StatusClean, status.Status)
	assert.Nil(t, status.RescanDueAt)
}

func TestRescanScheduler_QuarantinesOnMalicious(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)

	insertTestArtifact(t, db, "pypi:evil:1.0", "pypi", "evil", "1.0", model.StatusPendingScan, nil)

	cacheStore := &stubCacheStore{paths: map[string]string{"pypi:evil:1.0": tmpPath}}
	// Scanner returns MALICIOUS verdict.
	malScanner := &stubScanner{verdict: scanner.VerdictMalicious}
	scanEngine := scanner.NewEngine([]scanner.Scanner{malScanner}, 30*time.Second, 0)
	policyEng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, nil)

	sched := NewRescanScheduler(db, cacheStore, scanEngine, policyEng, config.RescanConfig{
		Enabled:       true,
		Interval:      "1h",
		BatchSize:     10,
		MaxConcurrent: 1,
	})

	ctx := context.Background()
	sched.runCycle(ctx)

	// Should be quarantined now.
	status := getArtifactStatus(t, db, "pypi:evil:1.0")
	assert.Equal(t, model.StatusQuarantined, status.Status)
	assert.Contains(t, status.QuarantineReason, "block threshold")
	assert.False(t, model.IsHardQuarantine(status.QuarantineReason), "a scanner verdict is a soft quarantine: %s", status.QuarantineReason)
	assert.Nil(t, status.RescanDueAt, "quarantined artifacts should not have rescan_due_at")

	// Audit log should record the quarantine event.
	var auditCount int
	err := db.Get(&auditCount, `SELECT COUNT(*) FROM audit_log WHERE event_type = 'QUARANTINED' AND artifact_id = 'pypi:evil:1.0'`)
	require.NoError(t, err)
	assert.Equal(t, 1, auditCount)
}

func TestRescanScheduler_ConcurrencyLimit(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)

	// Insert 10 PENDING_SCAN artifacts.
	for i := 0; i < 10; i++ {
		id := "pypi:pkg" + string(rune('a'+i)) + ":1.0"
		name := "pkg" + string(rune('a'+i))
		insertTestArtifact(t, db, id, "pypi", name, "1.0", model.StatusPendingScan, nil)
	}

	paths := make(map[string]string)
	for i := 0; i < 10; i++ {
		id := "pypi:pkg" + string(rune('a'+i)) + ":1.0"
		paths[id] = tmpPath
	}
	cacheStore := &stubCacheStore{paths: paths}

	// Scanner that tracks maximum concurrent invocations.
	var concurrent int64
	var maxConcurrent int64
	slowScanner := &concurrencyTracker{
		concurrent:    &concurrent,
		maxConcurrent: &maxConcurrent,
		delay:         50 * time.Millisecond,
	}

	scanEngine := scanner.NewEngine([]scanner.Scanner{slowScanner}, 30*time.Second, 0)
	policyEng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, nil)

	sched := NewRescanScheduler(db, cacheStore, scanEngine, policyEng, config.RescanConfig{
		Enabled:       true,
		Interval:      "1h",
		BatchSize:     10,
		MaxConcurrent: 3, // limit to 3 concurrent
	})

	ctx := context.Background()
	sched.runCycle(ctx)

	// Max concurrent scans should not exceed MaxConcurrent.
	assert.LessOrEqual(t, atomic.LoadInt64(&maxConcurrent), int64(3),
		"concurrent scans should not exceed max_concurrent=3")
}

// concurrencyTracker is a scanner that tracks concurrent invocations.
type concurrencyTracker struct {
	concurrent    *int64
	maxConcurrent *int64
	delay         time.Duration
}

func (s *concurrencyTracker) Name() string    { return "concurrency-tracker" }
func (s *concurrencyTracker) Version() string { return "1.0" }
func (s *concurrencyTracker) SupportedEcosystems() []scanner.Ecosystem {
	return []scanner.Ecosystem{scanner.EcosystemPyPI, scanner.EcosystemNPM, scanner.EcosystemNuGet, scanner.EcosystemDocker}
}
func (s *concurrencyTracker) Scan(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
	cur := atomic.AddInt64(s.concurrent, 1)
	// Update max seen concurrency.
	for {
		old := atomic.LoadInt64(s.maxConcurrent)
		if cur <= old || atomic.CompareAndSwapInt64(s.maxConcurrent, old, cur) {
			break
		}
	}
	time.Sleep(s.delay)
	atomic.AddInt64(s.concurrent, -1)
	return scanner.ScanResult{
		Verdict:    scanner.VerdictClean,
		Confidence: 0.9,
		ScannerID:  "concurrency-tracker",
		ScannedAt:  time.Now(),
	}, nil
}
func (s *concurrencyTracker) HealthCheck(_ context.Context) error { return nil }

func TestRescanScheduler_StartStop(t *testing.T) {
	db := setupTestDB(t)
	cacheStore := &stubCacheStore{paths: map[string]string{}}
	scanEngine := scanner.NewEngine(nil, 30*time.Second, 0)
	policyEng := policy.NewEngine(policy.EngineConfig{}, nil)

	sched := NewRescanScheduler(db, cacheStore, scanEngine, policyEng, config.RescanConfig{
		Enabled:       true,
		Interval:      "100ms",
		BatchSize:     10,
		MaxConcurrent: 1,
	})

	sched.Start()

	// Let it tick at least once.
	time.Sleep(250 * time.Millisecond)

	// Stop should be graceful and not hang.
	done := make(chan struct{})
	go func() {
		sched.Stop()
		close(done)
	}()

	select {
	case <-done:
		// Success.
	case <-time.After(5 * time.Second):
		t.Fatal("Stop() did not return within 5 seconds")
	}
}

// --- SBOM refresh on rescan ---

// sbomStubScanner emits an SBOM blob plus a resolved license, mimicking Trivy
// after the nuspec license extractor runs on a NuGet package.
type sbomStubScanner struct {
	verdict  scanner.Verdict
	sbom     []byte
	licenses []string
}

func (s *sbomStubScanner) Name() string    { return "sbom-stub" }
func (s *sbomStubScanner) Version() string  { return "1.0" }
func (s *sbomStubScanner) SupportedEcosystems() []scanner.Ecosystem {
	return []scanner.Ecosystem{scanner.EcosystemNuGet, scanner.EcosystemPyPI, scanner.EcosystemNPM, scanner.EcosystemDocker}
}
func (s *sbomStubScanner) Scan(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
	return scanner.ScanResult{
		Verdict:     s.verdict,
		Confidence:  0.9,
		ScannerID:   "sbom-stub",
		ScannedAt:   time.Now(),
		SBOMContent: s.sbom,
		SBOMFormat:  "cyclonedx-json",
		Licenses:    s.licenses,
	}, nil
}
func (s *sbomStubScanner) HealthCheck(_ context.Context) error { return nil }

// captureSBOMWriter records the last SBOM Write call for assertions.
type captureSBOMWriter struct {
	called     bool
	artifactID string
	licenses   []string
}

func (c *captureSBOMWriter) Write(_ context.Context, artifactID, _ string, _ []byte, licenses []string) error {
	c.called = true
	c.artifactID = artifactID
	c.licenses = licenses
	return nil
}

// TestRescanScheduler_RefreshesSBOMMetadataOnRescan guards the fix for the
// NuGet Hangfire license bug: rescanning an already-cached artifact must
// re-persist SBOM/license metadata (sbom_metadata.licenses_json), otherwise
// the corrected license extractor never reaches the admin UI or the cache-hit
// license gate.
func TestRescanScheduler_RefreshesSBOMMetadataOnRescan(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)

	insertTestArtifact(t, db, "nuget:hangfire.core:1.8.23", "nuget", "hangfire.core", "1.8.23", model.StatusPendingScan, nil)

	cacheStore := &stubCacheStore{paths: map[string]string{"nuget:hangfire.core:1.8.23": tmpPath}}
	sbomScanner := &sbomStubScanner{
		verdict:  scanner.VerdictClean,
		sbom:     []byte(`{"bomFormat":"CycloneDX"}`),
		licenses: []string{"LGPL-3.0-only"},
	}
	scanEngine := scanner.NewEngine([]scanner.Scanner{sbomScanner}, 30*time.Second, 0)
	policyEng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, nil)

	w := &captureSBOMWriter{}
	adapter.SetSBOMWriter(w)
	t.Cleanup(func() { adapter.SetSBOMWriter(nil) })

	sched := NewRescanScheduler(db, cacheStore, scanEngine, policyEng, config.RescanConfig{
		Enabled:       true,
		Interval:      "1h",
		BatchSize:     10,
		MaxConcurrent: 1,
	})

	sched.runCycle(context.Background())

	require.True(t, w.called, "rescan must refresh SBOM/license metadata")
	assert.Equal(t, "nuget:hangfire.core:1.8.23", w.artifactID)
	assert.Equal(t, []string{"LGPL-3.0-only"}, w.licenses)
}
