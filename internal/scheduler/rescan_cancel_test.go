package scheduler

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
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
