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

// cancellingScanner cancels the cycle context while it scans its first
// artifact, the way Stop() does during a running cycle, and returns the
// context error: the scan is cut off.
type cancellingScanner struct {
	namedScanner
	once   sync.Once
	cancel context.CancelFunc
}

func (s *cancellingScanner) Scan(ctx context.Context, a scanner.Artifact) (scanner.ScanResult, error) {
	s.once.Do(s.cancel)
	_, _ = s.namedScanner.Scan(ctx, a)
	return scanner.ScanResult{}, ctx.Err()
}

func insertPendingNPM(t *testing.T, n int) (map[string]string, []string) {
	t.Helper()
	tmpPath := createTempFile(t)
	paths := map[string]string{}
	var ids []string
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("npm:pkg%03d:1.0", i)
		ids = append(ids, id)
		paths[id] = tmpPath
	}
	return paths, ids
}

// A cycle started with a cancelled context does no work: no scan, no
// attempt counted, no audit row.
func TestRescanScheduler_RunCycle_CancelledContext_DoesNothing(t *testing.T) {
	db := setupTestDB(t)
	paths, ids := insertPendingNPM(t, 4)
	for _, id := range ids {
		insertTestArtifact(t, db, id, "npm", id, "1.0", model.StatusPendingScan, nil)
	}
	s := &namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	NewRescanScheduler(db, &stubCacheStore{paths: paths}, engine, newCleanPolicy(), rescanCfg(2)).runCycle(ctx)

	assert.Empty(t, s.scanned())
	for _, id := range ids {
		assert.Equal(t, model.StatusPendingScan, getArtifactStatus(t, db, id).Status, id)
		assert.Equal(t, 0, rescanAttempts(t, db, id), id)
	}
}

// A cancel during a cycle stops it before the next row and the next batch.
// The row whose scan was cut off by the cancel is not counted as a failed
// attempt and writes no SCAN_UNAVAILABLE: a shutdown is not a scanner outage.
func TestRescanScheduler_RunCycle_CancelMidCycle_StopsEarlyWithoutFailures(t *testing.T) {
	db := setupTestDB(t)
	paths, ids := insertPendingNPM(t, 6)
	for _, id := range ids {
		insertTestArtifact(t, db, id, "npm", id, "1.0", model.StatusPendingScan, nil)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &cancellingScanner{namedScanner: namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}, cancel: cancel}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)

	NewRescanScheduler(db, &stubCacheStore{paths: paths}, engine, newCleanPolicy(), rescanCfg(2)).runCycle(ctx)

	require.Len(t, s.scanned(), 1, "only the row in flight at the cancel is scanned")
	for _, id := range ids {
		assert.Equal(t, model.StatusPendingScan, getArtifactStatus(t, db, id).Status, id)
		assert.Equal(t, 0, rescanAttempts(t, db, id), id)
		assert.Equal(t, 0, countAudit(t, db, id, model.EventScanUnavailable), id)
	}
}

// ctxCache answers Get with the context error once ctx is cancelled, the way
// the remote backends (S3, Azure Blob, GCS) do.
type ctxCache struct{ stubCacheStore }

func (c *ctxCache) Get(ctx context.Context, id string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return c.stubCacheStore.Get(ctx, id)
}

// assertUntouched checks that a rescan left the row as it found it: still
// PENDING_SCAN, no attempt counted, no SCAN_UNAVAILABLE row.
func assertUntouched(t *testing.T, sched *RescanScheduler, id string) {
	t.Helper()
	assert.Equal(t, model.StatusPendingScan, getArtifactStatus(t, sched.db, id).Status)
	assert.Equal(t, 0, rescanAttempts(t, sched.db, id))
	assert.Equal(t, 0, countAudit(t, sched.db, id, model.EventScanUnavailable))
}

// A cache read cancelled by shutdown is not a storage outage.
func TestRescanScheduler_RescanArtifact_CacheGetCancelled_LeavesRowUntouched(t *testing.T) {
	db := setupTestDB(t)
	const id = "npm:pkg:1.0"
	insertTestArtifact(t, db, id, "npm", "pkg", "1.0", model.StatusPendingScan, nil)
	s := &namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)
	sched := NewRescanScheduler(db, &ctxCache{stubCacheStore{paths: map[string]string{id: createTempFile(t)}}},
		engine, newCleanPolicy(), rescanCfg(10))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	sched.rescanArtifact(ctx, selectOne(t, sched, id))

	assert.Empty(t, s.scanned())
	assertUntouched(t, sched, id)
}

// A best_effort scanner that the cancel cuts off returns the context error.
// It must not fail open to CLEAN.
func TestRescanScheduler_RescanArtifact_BestEffortScannerCancelled_StaysPending(t *testing.T) {
	db := setupTestDB(t)
	const id = "npm:pkg:1.0"
	insertTestArtifact(t, db, id, "npm", "pkg", "1.0", model.StatusPendingScan, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &cancellingScanner{namedScanner: namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}, cancel: cancel}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)
	sched := NewRescanScheduler(db, &stubCacheStore{paths: map[string]string{id: createTempFile(t)}},
		engine, newCleanPolicy(), rescanCfg(10))

	sched.rescanArtifact(ctx, selectOne(t, sched, id))

	require.Len(t, s.scanned(), 1)
	assertUntouched(t, sched, id)
}

// suspiciousScanner returns a SUSPICIOUS verdict with one MEDIUM finding,
// which balanced mode sends to AI triage.
type suspiciousScanner struct{ namedScanner }

func (s *suspiciousScanner) Scan(ctx context.Context, a scanner.Artifact) (scanner.ScanResult, error) {
	_, _ = s.namedScanner.Scan(ctx, a)
	return scanner.ScanResult{
		Verdict: scanner.VerdictSuspicious, Confidence: 0.9, ScannerID: s.name, ScannedAt: time.Now(),
		Findings: []scanner.Finding{{Severity: scanner.SeverityMedium, Category: "test", Description: "medium finding"}},
	}, nil
}

// cancellingTriage cancels the context during the triage call (shutdown
// during policy evaluation) and returns the context error.
type cancellingTriage struct{ cancel context.CancelFunc }

func (c *cancellingTriage) Triage(ctx context.Context, _ policy.TriageRequest) (policy.TriageResponse, error) {
	c.cancel()
	return policy.TriageResponse{}, ctx.Err()
}

// A cancel during policy evaluation must not write the decision built from
// a cut-off lookup (here a triage error, which maps to QUARANTINE).
func TestRescanScheduler_RescanArtifact_CancelDuringPolicy_LeavesRowUntouched(t *testing.T) {
	db := setupTestDB(t)
	const id = "npm:pkg:1.0"
	insertTestArtifact(t, db, id, "npm", "pkg", "1.0", model.StatusPendingScan, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &suspiciousScanner{namedScanner{name: "stub", ecos: []scanner.Ecosystem{scanner.EcosystemNPM}}}
	engine := scanner.NewEngine([]scanner.Scanner{s}, 30*time.Second, 0)
	pol := policy.NewEngine(policy.EngineConfig{
		Mode:                policy.PolicyModeBalanced,
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
		AITriage:            config.AITriageConfig{Enabled: true, MinConfidence: 0.5},
	}, nil, policy.WithTriageClient(&cancellingTriage{cancel: cancel}))
	sched := NewRescanScheduler(db, &stubCacheStore{paths: map[string]string{id: createTempFile(t)}},
		engine, pol, rescanCfg(10))

	sched.rescanArtifact(ctx, selectOne(t, sched, id))

	require.Len(t, s.scanned(), 1)
	assertUntouched(t, sched, id)
	assert.Equal(t, 0, countAudit(t, db, id, model.EventQuarantined))
}
