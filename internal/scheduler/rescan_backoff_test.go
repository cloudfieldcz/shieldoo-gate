package scheduler

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

func TestRescanScheduler_BackoffDelay_DoublesUpToInterval(t *testing.T) {
	hourly := NewRescanScheduler(nil, nil, nil, nil, config.RescanConfig{Enabled: true, Interval: "1h"})
	for attempts, want := range map[int]time.Duration{
		1:   5 * time.Minute,
		2:   10 * time.Minute,
		3:   20 * time.Minute,
		4:   40 * time.Minute,
		5:   time.Hour,
		6:   time.Hour,
		100: time.Hour,
	} {
		assert.Equal(t, want, hourly.backoffDelay(attempts), "attempt %d", attempts)
	}
	// After a long outage a row must unblock within about an hour of the
	// scanner recovering, whatever rescan.interval is.
	daily := NewRescanScheduler(nil, nil, nil, nil, config.RescanConfig{Enabled: true, Interval: "24h"})
	for attempts, want := range map[int]time.Duration{
		1:   5 * time.Minute,
		4:   40 * time.Minute,
		5:   maxBackoffDelay,
		100: maxBackoffDelay,
	} {
		assert.Equal(t, want, daily.backoffDelay(attempts), "24h attempt %d", attempts)
	}
	short := NewRescanScheduler(nil, nil, nil, nil, config.RescanConfig{Enabled: true, Interval: "30s"})
	assert.Equal(t, 30*time.Second, short.backoffDelay(1))
	assert.Equal(t, 30*time.Second, short.backoffDelay(4))
}

func outageScheduler(t *testing.T, db *config.GateDB, id, path string) *RescanScheduler {
	t.Helper()
	engine := scanner.NewEngine([]scanner.Scanner{&stubScanner{shouldFail: true}}, 30*time.Second, 0)
	policyEng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:     scanner.VerdictMalicious,
		OnScanError:        policy.ScanErrorModeQuarantine,
		ScannerCriticality: map[string]scanner.Criticality{"stub": scanner.CriticalityRequired},
	}, nil)
	return NewRescanScheduler(db, &stubCacheStore{paths: map[string]string{id: path}}, engine, policyEng,
		config.RescanConfig{Enabled: true, Interval: "1h", BatchSize: 10, MaxConcurrent: 1})
}

func rescanAttempts(t *testing.T, db *config.GateDB, id string) int {
	t.Helper()
	var n int
	require.NoError(t, db.Get(&n, `SELECT rescan_attempts FROM artifact_status WHERE artifact_id = ?`, id))
	return n
}

func countAudit(t *testing.T, db *config.GateDB, id string, ev model.EventType) int {
	t.Helper()
	var n int
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM audit_log WHERE artifact_id = ? AND event_type = ?`, id, string(ev)))
	return n
}

// During a required-scanner outage each pending row backs off 5m, 10m,
// 20m, ... and writes one SCAN_UNAVAILABLE row for the outage, not one per
// retry: audit_log is append-only.
func TestRescanScheduler_ScannerOutage_BacksOffAndAuditsOnce(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)
	const id = "pypi:pkg:1.0"
	insertTestArtifact(t, db, id, "pypi", "pkg", "1.0", model.StatusPendingScan, nil)
	sched := outageScheduler(t, db, id, tmpPath)

	for attempt, wantDelay := range []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute} {
		before := time.Now().UTC()
		sched.runCycle(context.Background())

		st := getArtifactStatus(t, db, id)
		assert.Equal(t, model.StatusPendingScan, st.Status)
		assert.Equal(t, attempt+1, rescanAttempts(t, db, id))
		require.NotNil(t, st.RescanDueAt)
		assert.WithinDuration(t, before.Add(wantDelay), *st.RescanDueAt, 30*time.Second, "attempt %d", attempt+1)
		assert.Equal(t, 1, countAudit(t, db, id, model.EventScanUnavailable), "attempt %d", attempt+1)

		_, err := db.Exec(`UPDATE artifact_status SET rescan_due_at = ? WHERE artifact_id = ?`, time.Now().UTC().Add(-time.Second), id)
		require.NoError(t, err)
	}
}

func TestRescanScheduler_Success_ResetsAttempts(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)
	const id = "npm:pkg:1.0"
	insertTestArtifact(t, db, id, "npm", "pkg", "1.0", model.StatusPendingScan, nil)
	_, err := db.Exec(`UPDATE artifact_status SET rescan_attempts = 4 WHERE artifact_id = ?`, id)
	require.NoError(t, err)
	s := &namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)

	NewRescanScheduler(db, &stubCacheStore{paths: map[string]string{id: tmpPath}}, engine, newCleanPolicy(), rescanCfg(10)).runCycle(context.Background())

	assert.Equal(t, model.StatusClean, getArtifactStatus(t, db, id).Status)
	assert.Equal(t, 0, rescanAttempts(t, db, id))
}

// Only a fresh fetch repairs an evicted artifact, so a cache miss waits a
// full interval, not the short outage retry.
func TestRescanScheduler_CacheMiss_RetriesAfterFullInterval(t *testing.T) {
	db := setupTestDB(t)
	const id = "npm:gone:1.0"
	insertTestArtifact(t, db, id, "npm", "gone", "1.0", model.StatusPendingScan, nil)
	s := &namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)

	before := time.Now().UTC()
	NewRescanScheduler(db, &stubCacheStore{}, engine, newCleanPolicy(),
		config.RescanConfig{Enabled: true, Interval: "24h", BatchSize: 10, MaxConcurrent: 1}).runCycle(context.Background())

	st := getArtifactStatus(t, db, id)
	require.NotNil(t, st.RescanDueAt)
	assert.WithinDuration(t, before.Add(24*time.Hour), *st.RescanDueAt, 30*time.Second)
}

// One cycle attempts at most maxCycleBatches batches; the rest wait for the
// next tick.
func TestRescanScheduler_RunCycle_CapsRowsPerTick(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)
	const batch = 2
	total := batch*maxCycleBatches + 3
	paths := map[string]string{}
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("npm:pkg%03d:1.0", i)
		insertTestArtifact(t, db, id, "npm", fmt.Sprintf("pkg%03d", i), "1.0", model.StatusPendingScan, nil)
		paths[id] = tmpPath
	}
	s := &namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)
	sched := NewRescanScheduler(db, &stubCacheStore{paths: paths}, engine, newCleanPolicy(), rescanCfg(batch))

	sched.runCycle(context.Background())
	assert.Len(t, s.scanned(), batch*maxCycleBatches)

	sched.runCycle(context.Background())
	assert.Len(t, s.scanned(), total)
}

// failingCache fails every Get with a storage error (not a miss).
type failingCache struct{ stubCacheStore }

func (c *failingCache) Get(context.Context, string) (string, error) {
	return "", errors.New("storage backend unreachable")
}

// A scan-engine error and a cache error are outages too: the first failed
// attempt writes SCAN_UNAVAILABLE, the retries do not.
func TestRescanScheduler_ScanErrorAndCacheError_AuditOncePerOutage(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)
	const scanErrID = "bogus:pkg:1.0" // unknown ecosystem: ScanAll returns an error
	const cacheErrID = "npm:pkg:1.0"
	insertTestArtifact(t, db, scanErrID, "bogus", "pkg", "1.0", model.StatusPendingScan, nil)
	insertTestArtifact(t, db, cacheErrID, "npm", "pkg", "1.0", model.StatusPendingScan, nil)
	s := &namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)
	cfg := config.RescanConfig{Enabled: true, Interval: "1h", BatchSize: 10, MaxConcurrent: 1}
	scanSched := NewRescanScheduler(db, &stubCacheStore{paths: map[string]string{scanErrID: tmpPath}}, engine, newCleanPolicy(), cfg)
	cacheSched := NewRescanScheduler(db, &failingCache{}, engine, newCleanPolicy(), cfg)

	for attempt := 1; attempt <= 3; attempt++ {
		scanSched.rescanArtifact(context.Background(), selectOne(t, scanSched, scanErrID))
		cacheSched.rescanArtifact(context.Background(), selectOne(t, cacheSched, cacheErrID))
		for _, id := range []string{scanErrID, cacheErrID} {
			assert.Equal(t, attempt, rescanAttempts(t, db, id), "%s attempt %d", id, attempt)
			assert.Equal(t, 1, countAudit(t, db, id, model.EventScanUnavailable), "%s attempt %d", id, attempt)
		}
	}
}

// selectOne returns the artifact row the scheduler would select for id.
func selectOne(t *testing.T, s *RescanScheduler, id string) artifactRow {
	t.Helper()
	var row artifactRow
	require.NoError(t, s.db.Get(&row,
		`SELECT a.id, a.ecosystem, a.name, a.version, a.sha256, a.storage_path, a.size_bytes, a.upstream_url, st.rescan_attempts
		 FROM artifacts a JOIN artifact_status st ON a.id = st.artifact_id WHERE a.id = ?`, id))
	return row
}

// A failure that finishes after a manual rescan reset the count must not
// overwrite the reset: the failure UPDATE compares the attempt count.
func TestRescanScheduler_RecordFailure_AfterManualReset_KeepsReset(t *testing.T) {
	db := setupTestDB(t)
	const id = "npm:pkg:1.0"
	insertTestArtifact(t, db, id, "npm", "pkg", "1.0", model.StatusPendingScan, nil)
	_, err := db.Exec(`UPDATE artifact_status SET rescan_attempts = 3 WHERE artifact_id = ?`, id)
	require.NoError(t, err)
	sched := NewRescanScheduler(db, &stubCacheStore{}, nil, nil, rescanCfg(10))
	stale := selectOne(t, sched, id)

	now := time.Now().UTC()
	_, err = db.Exec(`UPDATE artifact_status SET rescan_attempts = 0, rescan_due_at = ? WHERE artifact_id = ?`, now, id)
	require.NoError(t, err)
	sched.recordFailure(stale)

	assert.Equal(t, 0, rescanAttempts(t, db, id))
	st := getArtifactStatus(t, db, id)
	require.NotNil(t, st.RescanDueAt)
	assert.WithinDuration(t, now, *st.RescanDueAt, time.Second, "the manual rescan stays due now")
}
