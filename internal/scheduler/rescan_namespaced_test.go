package scheduler

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// namedScanner is a clean scanner with a configurable name and ecosystems
// that counts the artifacts it scanned.
type namedScanner struct {
	name string
	ecos []scanner.Ecosystem
	mu   sync.Mutex
	ids  []string
}

func (s *namedScanner) Name() string                             { return s.name }
func (s *namedScanner) Version() string                          { return "1.0" }
func (s *namedScanner) SupportedEcosystems() []scanner.Ecosystem { return s.ecos }
func (s *namedScanner) HealthCheck(_ context.Context) error      { return nil }
func (s *namedScanner) Scan(_ context.Context, a scanner.Artifact) (scanner.ScanResult, error) {
	s.mu.Lock()
	s.ids = append(s.ids, a.ID)
	s.mu.Unlock()
	return scanner.ScanResult{Verdict: scanner.VerdictClean, Confidence: 1, ScannerID: s.name, ScannedAt: time.Now()}, nil
}

func (s *namedScanner) scanned() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ids...)
}

func scannerNamesFor(t *testing.T, db *config.GateDB, artifactID string) []string {
	t.Helper()
	var names []string
	require.NoError(t, db.Select(&names, `SELECT DISTINCT scanner_name FROM scan_results WHERE artifact_id = ? ORDER BY scanner_name`, artifactID))
	return names
}

func newCleanPolicy() *policy.Engine {
	return policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, nil)
}

func rescanCfg(batch int) config.RescanConfig {
	return config.RescanConfig{Enabled: true, Interval: "1h", BatchSize: batch, MaxConcurrent: 1}
}

// Integration: an artifact from an extra upstream index (namespaced
// ecosystem) is scanned by exactly the scanner set of its base ecosystem,
// for every ecosystem with extra-index support.
func TestRescanScheduler_NamespacedArtifact_GetsBaseEcosystemScannerSet(t *testing.T) {
	for _, base := range []string{"pypi", "npm", "nuget", "maven", "rubygems", "go"} {
		t.Run(base, func(t *testing.T) {
			db := setupTestDB(t)
			tmpPath := createTempFile(t)
			plainID := base + ":pkg:1.0"
			privateID := base + "__private:pkg:1.0"
			insertTestArtifact(t, db, plainID, base, "pkg", "1.0", model.StatusPendingScan, nil)
			insertTestArtifact(t, db, privateID, base+"__private", "pkg", "1.0", model.StatusPendingScan, nil)

			matching := &namedScanner{name: "matching", ecos: []scanner.Ecosystem{scanner.Ecosystem(base)}}
			other := &namedScanner{name: "other-eco", ecos: []scanner.Ecosystem{scanner.EcosystemDocker}}
			engine := scanner.NewEngine([]scanner.Scanner{matching, other}, 30*time.Second, 0)
			cs := &stubCacheStore{paths: map[string]string{plainID: tmpPath, privateID: tmpPath}}

			NewRescanScheduler(db, cs, engine, newCleanPolicy(), rescanCfg(10)).runCycle(context.Background())

			assert.Equal(t, []string{"matching"}, scannerNamesFor(t, db, plainID))
			assert.Equal(t, scannerNamesFor(t, db, plainID), scannerNamesFor(t, db, privateID))
			assert.Equal(t, model.StatusClean, getArtifactStatus(t, db, privateID).Status)
		})
	}
}

// A rescan normally skips the AI scanner (same bytes, same answer). An
// artifact with no scan results at all was never scanned, so the AI scanner
// runs for it.
func TestRescanScheduler_NeverScannedArtifact_RunsAIScanner(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)
	insertTestArtifact(t, db, "npm__private:fresh:1.0", "npm__private", "fresh", "1.0", model.StatusPendingScan, nil)
	insertTestArtifact(t, db, "npm:seen:1.0", "npm", "seen", "1.0", model.StatusPendingScan, nil)
	insertTestArtifact(t, db, "maven__private:g:a:1.0:a-1.0.jar", "maven__private", "g:a", "1.0", model.StatusPendingScan, nil)
	_, err := db.Exec(`INSERT INTO scan_results (artifact_id, scanned_at, scanner_name, scanner_version, verdict, confidence, findings_json, duration_ms)
		VALUES ('npm:seen:1.0', ?, 'guarddog', '1', 'CLEAN', 1, '[]', 1),
		       ('maven__private:g:a:1.0:a-1.0.jar', ?, 'extra-licenses', '', 'CLEAN', 0, '[]', 0)`, time.Now(), time.Now())
	require.NoError(t, err)

	ai := &namedScanner{name: "ai-scanner", ecos: []scanner.Ecosystem{scanner.EcosystemNPM, scanner.EcosystemMaven}}
	engine := scanner.NewEngine([]scanner.Scanner{ai}, 30*time.Second, 0)
	cs := &stubCacheStore{paths: map[string]string{
		"npm__private:fresh:1.0": tmpPath, "npm:seen:1.0": tmpPath, "maven__private:g:a:1.0:a-1.0.jar": tmpPath,
	}}

	NewRescanScheduler(db, cs, engine, newCleanPolicy(), rescanCfg(10)).runCycle(context.Background())

	assert.ElementsMatch(t, []string{"npm__private:fresh:1.0", "maven__private:g:a:1.0:a-1.0.jar"}, ai.scanned(),
		"the AI scanner runs only for never-scanned artifacts (extra-licenses is not a scan)")
}

// One cycle drains every pending batch, so a large backlog (e.g. the
// extra-index artifacts queued by SQL migration 046) is not left waiting one
// rescan interval per batch.
func TestRescanScheduler_RunCycle_DrainsAllBatches(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)
	paths := map[string]string{}
	for i := 0; i < 7; i++ {
		id := fmt.Sprintf("npm__private:pkg%d:1.0", i)
		insertTestArtifact(t, db, id, "npm__private", fmt.Sprintf("pkg%d", i), "1.0", model.StatusPendingScan, nil)
		paths[id] = tmpPath
	}
	s := &namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)

	NewRescanScheduler(db, &stubCacheStore{paths: paths}, engine, newCleanPolicy(), rescanCfg(2)).runCycle(context.Background())

	var pending int
	require.NoError(t, db.Get(&pending, `SELECT COUNT(*) FROM artifact_status WHERE status = 'PENDING_SCAN'`))
	assert.Equal(t, 0, pending)
	assert.Len(t, s.scanned(), 7)
}

// A row that stays PENDING_SCAN after its attempt (here: evicted from the
// cache) must not make the drain loop spin.
func TestRescanScheduler_RunCycle_StuckRowsDoNotLoop(t *testing.T) {
	db := setupTestDB(t)
	for i := 0; i < 3; i++ {
		insertTestArtifact(t, db, fmt.Sprintf("npm:gone%d:1.0", i), "npm", fmt.Sprintf("gone%d", i), "1.0", model.StatusPendingScan, nil)
	}
	s := &namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)

	done := make(chan struct{})
	go func() {
		NewRescanScheduler(db, &stubCacheStore{}, engine, newCleanPolicy(), rescanCfg(1)).runCycle(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runCycle did not return: drain loop spins on rows that stay pending")
	}
}

// Start runs a first cycle right away, so rows queued while the gate was
// down (or by a migration) do not wait a full interval.
func TestRescanScheduler_Start_RunsInitialCycle(t *testing.T) {
	db := setupTestDB(t)
	// ":memory:" is per connection; the test reads while the scheduler runs.
	db.DB.SetMaxOpenConns(1)
	tmpPath := createTempFile(t)
	insertTestArtifact(t, db, "npm__private:pkg:1.0", "npm__private", "pkg", "1.0", model.StatusPendingScan, nil)
	s := &namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)
	sched := NewRescanScheduler(db, &stubCacheStore{paths: map[string]string{"npm__private:pkg:1.0": tmpPath}}, engine, newCleanPolicy(),
		config.RescanConfig{Enabled: true, Interval: "24h", BatchSize: 10, MaxConcurrent: 1})

	sched.Start()
	t.Cleanup(sched.Stop)

	assert.Eventually(t, func() bool {
		var status string
		err := db.Get(&status, `SELECT status FROM artifact_status WHERE artifact_id = 'npm__private:pkg:1.0'`)
		return err == nil && status == string(model.StatusClean)
	}, 5*time.Second, 20*time.Millisecond)
}

// Rows that stay pending (evicted from the cache) and fill a whole batch
// must not hide the rows behind them for the rest of the cycle.
func TestRescanScheduler_RunCycle_StuckBatchDoesNotStarveLaterRows(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)
	for i := 0; i < 3; i++ {
		insertTestArtifact(t, db, fmt.Sprintf("npm:a-gone%d:1.0", i), "npm", fmt.Sprintf("a-gone%d", i), "1.0", model.StatusPendingScan, nil)
	}
	insertTestArtifact(t, db, "npm:z-cached:1.0", "npm", "z-cached", "1.0", model.StatusPendingScan, nil)
	// The evicted rows were accessed last, so they come first by recency.
	_, err := db.Exec(`UPDATE artifacts SET last_accessed_at = ? WHERE id LIKE 'npm:a-gone%'`, time.Now().UTC().Add(time.Hour))
	require.NoError(t, err)
	s := &namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)
	cs := &stubCacheStore{paths: map[string]string{"npm:z-cached:1.0": tmpPath}}

	NewRescanScheduler(db, cs, engine, newCleanPolicy(), rescanCfg(3)).runCycle(context.Background())

	assert.Equal(t, model.StatusClean, getArtifactStatus(t, db, "npm:z-cached:1.0").Status)
}

// hookScanner runs a hook during Scan (e.g. another replica writing the
// status) and returns CLEAN.
type hookScanner struct {
	namedScanner
	hook func()
}

func (h *hookScanner) Scan(ctx context.Context, a scanner.Artifact) (scanner.ScanResult, error) {
	h.hook()
	return h.namedScanner.Scan(ctx, a)
}

// A status written by another replica or path while the rescan runs (here a
// hard quarantine) wins: the rescan writes no status, no scan results and no
// audit row of its own.
func TestRescanScheduler_ConcurrentQuarantine_NotOverwrittenNoResultsNoAudit(t *testing.T) {
	for _, verdict := range []scanner.Verdict{scanner.VerdictClean, scanner.VerdictMalicious} {
		t.Run(string(verdict), func(t *testing.T) {
			db := setupTestDB(t)
			tmpPath := createTempFile(t)
			const id = "npm__private:pkg:1.0"
			insertTestArtifact(t, db, id, "npm__private", "pkg", "1.0", model.StatusPendingScan, nil)
			const hard = "manual quarantine via API"
			hs := &hookScanner{namedScanner: namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}}
			hs.hook = func() {
				_, err := db.Exec(`UPDATE artifact_status SET status = 'QUARANTINED', quarantine_reason = ? WHERE artifact_id = ?`, hard, id)
				require.NoError(t, err)
			}
			vs := &verdictOverride{Scanner: hs, verdict: verdict}
			engine := scanner.NewEngine([]scanner.Scanner{vs}, 30*time.Second, 0)

			NewRescanScheduler(db, &stubCacheStore{paths: map[string]string{id: tmpPath}}, engine, newCleanPolicy(), rescanCfg(10)).runCycle(context.Background())

			st := getArtifactStatus(t, db, id)
			assert.Equal(t, model.StatusQuarantined, st.Status)
			assert.Equal(t, hard, st.QuarantineReason)
			assert.Empty(t, scannerNamesFor(t, db, id), "no scan results written for a row the rescan did not update")
			var audits int
			require.NoError(t, db.Get(&audits, `SELECT COUNT(*) FROM audit_log WHERE artifact_id = ? AND event_type IN ('SCANNED', 'QUARANTINED', 'ALLOWED_WITH_WARNING')`, id))
			assert.Equal(t, 0, audits)
		})
	}
}

// verdictOverride wraps a scanner and replaces its verdict.
type verdictOverride struct {
	scanner.Scanner
	verdict scanner.Verdict
}

func (v *verdictOverride) Scan(ctx context.Context, a scanner.Artifact) (scanner.ScanResult, error) {
	r, err := v.Scanner.Scan(ctx, a)
	r.Verdict = v.verdict
	return r, err
}

// countingCache counts Get calls.
type countingCache struct {
	stubCacheStore
	gets int
}

func (c *countingCache) Get(ctx context.Context, id string) (string, error) {
	c.gets++
	return c.stubCacheStore.Get(ctx, id)
}

// A row whose rescan_due_at lies in the future is not picked up. A row that
// stays pending (evicted from the cache) is pushed back by one interval, so
// the next cycle (startup, a queued manual rescan) does not retry it.
func TestRescanScheduler_RespectsRescanDueAt_BacksOffCacheMiss(t *testing.T) {
	db := setupTestDB(t)
	future := time.Now().UTC().Add(time.Hour)
	insertTestArtifact(t, db, "npm:later:1.0", "npm", "later", "1.0", model.StatusPendingScan, &future)
	insertTestArtifact(t, db, "npm:gone:1.0", "npm", "gone", "1.0", model.StatusPendingScan, nil)
	s := &namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)
	cs := &countingCache{}
	sched := NewRescanScheduler(db, cs, engine, newCleanPolicy(), rescanCfg(10))

	sched.runCycle(context.Background())
	assert.Equal(t, 1, cs.gets, "only the due row is attempted")
	st := getArtifactStatus(t, db, "npm:gone:1.0")
	assert.Equal(t, model.StatusPendingScan, st.Status)
	require.NotNil(t, st.RescanDueAt)
	assert.True(t, st.RescanDueAt.After(time.Now().UTC()), "evicted row is pushed back")

	sched.runCycle(context.Background())
	assert.Equal(t, 1, cs.gets, "the evicted row is not retried in the next cycle")
}
