// Package scheduler implements background scheduling for artifact rescans.
package scheduler

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sync/semaphore"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// artifactRow holds the DB columns needed for rescan selection.
type artifactRow struct {
	ID          string `db:"id"`
	Ecosystem   string `db:"ecosystem"`
	Name        string `db:"name"`
	Version     string `db:"version"`
	SHA256      string `db:"sha256"`
	StoragePath string `db:"storage_path"`
	SizeBytes   int64  `db:"size_bytes"`
	UpstreamURL string `db:"upstream_url"`
}

// RescanScheduler processes manually triggered rescans (PENDING_SCAN).
// It runs on a background ticker but can be woken up immediately via Notify().
type RescanScheduler struct {
	db            *config.GateDB
	cache         cache.CacheStore
	scanEngine    *scanner.Engine
	policyEngine  *policy.Engine
	interval      time.Duration
	batchSize     int
	maxConcurrent int64
	sem           *semaphore.Weighted
	notify        chan struct{}
	cancel        context.CancelFunc
	wg            sync.WaitGroup
}

// NewRescanScheduler creates a new scheduler with the given configuration.
func NewRescanScheduler(
	db *config.GateDB,
	cacheStore cache.CacheStore,
	scanEngine *scanner.Engine,
	policyEngine *policy.Engine,
	cfg config.RescanConfig,
) *RescanScheduler {
	interval, err := time.ParseDuration(cfg.Interval)
	if err != nil || interval <= 0 {
		interval = 24 * time.Hour
	}

	batchSize := cfg.BatchSize
	if batchSize <= 0 {
		batchSize = 100
	}

	maxConc := int64(cfg.MaxConcurrent)
	if maxConc <= 0 {
		maxConc = 5
	}

	return &RescanScheduler{
		db:            db,
		cache:         cacheStore,
		scanEngine:    scanEngine,
		policyEngine:  policyEngine,
		interval:      interval,
		batchSize:     batchSize,
		maxConcurrent: maxConc,
		sem:           semaphore.NewWeighted(maxConc),
		notify:        make(chan struct{}, 1),
	}
}

// Start begins the background scheduler goroutine.
func (s *RescanScheduler) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.run(ctx)
	}()

	log.Info().
		Dur("interval", s.interval).
		Int("batch_size", s.batchSize).
		Int64("max_concurrent", s.maxConcurrent).
		Msg("rescan scheduler started")

	// Run a first cycle right away: rows queued while the gate was down, or
	// by a migration, must not wait a full interval.
	s.Notify()
}

// Notify wakes up the scheduler to process pending rescans immediately.
// Non-blocking: if a notification is already pending, the call is a no-op.
func (s *RescanScheduler) Notify() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

// Stop gracefully shuts down the scheduler and waits for in-flight scans.
func (s *RescanScheduler) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
	log.Info().Msg("rescan scheduler stopped")
}

// run is the main loop: tick or notify, run cycle, repeat.
func (s *RescanScheduler) run(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runCycle(ctx)
		case <-s.notify:
			s.runCycle(ctx)
		}
	}
}

// runCycle processes every artifact queued for rescan, batchSize at a time,
// so a large backlog is drained in one cycle instead of one batch per
// interval. Batches are read in artifact-ID order after the last ID of the
// previous batch, so every pending row is attempted once per cycle: a row
// that stays PENDING_SCAN after its attempt (scan error, cache miss, retry
// later) neither repeats within the cycle nor hides the rows after it.
func (s *RescanScheduler) runCycle(ctx context.Context) {
	total := 0
	afterID := ""
	for ctx.Err() == nil {
		artifacts, err := s.selectArtifacts(ctx, afterID)
		if err != nil {
			log.Error().Err(err).Msg("rescan scheduler: failed to select artifacts")
			return
		}
		if len(artifacts) == 0 {
			break
		}
		if total == 0 {
			log.Info().Int("count", len(artifacts)).Msg("rescan scheduler: starting cycle")
		}
		s.runBatch(ctx, artifacts)
		total += len(artifacts)
		if len(artifacts) < s.batchSize {
			break
		}
		afterID = artifacts[len(artifacts)-1].ID
	}
	if total == 0 {
		log.Debug().Msg("rescan scheduler: no artifacts due for rescan")
		return
	}
	log.Info().Int("count", total).Msg("rescan scheduler: cycle complete")
}

// runBatch rescans one batch concurrently, bounded by maxConcurrent.
func (s *RescanScheduler) runBatch(ctx context.Context, artifacts []artifactRow) {
	var wg sync.WaitGroup
	for _, art := range artifacts {
		if ctx.Err() != nil {
			break
		}
		if err := s.sem.Acquire(ctx, 1); err != nil {
			break
		}
		wg.Add(1)
		go func(a artifactRow) {
			defer wg.Done()
			defer s.sem.Release(1)
			s.rescanArtifact(ctx, a)
		}(art)
	}
	wg.Wait()
}

// selectArtifacts queries up to batchSize artifacts queued for rescan
// (PENDING_SCAN) with an ID greater than afterID ("" starts at the first),
// in ID order. Only queued rescans are processed; automatic periodic rescans
// of CLEAN/SUSPICIOUS artifacts are not performed.
func (s *RescanScheduler) selectArtifacts(ctx context.Context, afterID string) ([]artifactRow, error) {
	var rows []artifactRow
	err := s.db.SelectContext(ctx, &rows,
		`SELECT a.id, a.ecosystem, a.name, a.version, a.sha256, a.storage_path, a.size_bytes, a.upstream_url
		 FROM artifacts a
		 JOIN artifact_status s ON a.id = s.artifact_id
		 WHERE s.status = 'PENDING_SCAN' AND a.id > ?
		 ORDER BY a.id
		 LIMIT ?`,
		afterID, s.batchSize,
	)
	if err != nil {
		return nil, fmt.Errorf("rescan scheduler: selecting artifacts: %w", err)
	}
	return rows, nil
}

// rescanArtifact performs the rescan pipeline for a single artifact:
// cache check -> scan -> policy evaluate -> update status + audit log.
func (s *RescanScheduler) rescanArtifact(ctx context.Context, art artifactRow) {
	// 1. Verify artifact still exists in cache. A row with an empty sha256
	// (typosquat synthetic row, migration-048 legacy stub) vouches for no
	// bytes, so a blob under its id is treated as a miss, like the npm serve
	// path does; the integrity check would otherwise write an unreleasable
	// hard INTEGRITY quarantine.
	localPath, err := s.cache.Get(ctx, art.ID)
	if err == nil && art.SHA256 == "" {
		log.Warn().Str("artifact", art.ID).Msg("rescan scheduler: artifact row has no SHA-256, treating as cache miss")
		err = cache.ErrNotFound
	}
	if err != nil {
		if err == cache.ErrNotFound {
			// Artifact evicted from cache. Clear rescan_due_at, skip.
			log.Warn().Str("artifact", art.ID).Msg("rescan scheduler: artifact not in cache, skipping")
			s.clearRescanDueAt(art.ID)
			return
		}
		log.Error().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: cache get error, skipping")
		return
	}

	// 2. SHA256 integrity verification — FAIL-CLOSED.
	// If the cached file has been tampered with, quarantine immediately. The
	// scheduler does not hold the artifact lock: a mismatch is re-checked
	// under it, so a concurrent Docker tag sync is not mistaken for tampering (#416).
	if localPath, err = adapter.VerifyCacheHitIntegrity(ctx, s.db, s.cache, art.ID, localPath); err != nil {
		log.Error().Err(err).Str("artifact", art.ID).Msg("SECURITY: rescan integrity violation — cached file tampered")
		// VerifyCacheIntegrity already quarantined the artifact and wrote audit log.
		return
	}

	// 3. Build scanner.Artifact.
	scanArtifact := scanner.Artifact{
		ID:          art.ID,
		Ecosystem:   scanner.Ecosystem(art.Ecosystem),
		Name:        art.Name,
		Version:     art.Version,
		LocalPath:   localPath,
		SHA256:      art.SHA256,
		SizeBytes:   art.SizeBytes,
		UpstreamURL: art.UpstreamURL,
	}

	// 3. Scan with all applicable scanners, excluding AI scanner (its results
	// are deterministic for the same artifact content — no value in re-running)
	// unless the artifact was never scanned: then nothing has run yet, and the
	// AI scanner gives the same coverage as on a fresh pull.
	var exclude []string
	if s.hasScanResults(ctx, art.ID) {
		exclude = append(exclude, "ai-scanner")
	}
	scanReport, scanErr := s.scanEngine.ScanAll(ctx, scanArtifact, exclude...)
	if scanErr != nil {
		log.Error().Err(scanErr).Str("artifact", art.ID).Msg("rescan scheduler: scan error, preserving current status")
		s.updateRescanDueAt(art.ID, time.Now().UTC().Add(s.interval))
		return
	}
	results := scanReport.Results

	// Log individual scanner results for observability.
	for _, sr := range results {
		l := log.Info().
			Str("artifact", art.ID).
			Str("scanner", sr.ScannerID).
			Str("verdict", string(sr.Verdict)).
			Float32("confidence", sr.Confidence).
			Dur("duration", sr.Duration)
		if sr.Error != nil {
			l = l.Err(sr.Error)
		}
		if len(sr.Findings) > 0 {
			l = l.Int("findings", len(sr.Findings))
		}
		l.Msg("rescan: scan result")
	}

	// 4. Policy evaluation (only when scan succeeded).
	decision := s.policyEngine.EvaluateReport(ctx, scanArtifact, scanReport)

	log.Info().
		Str("artifact", art.ID).
		Str("action", string(decision.Action)).
		Str("reason", decision.Reason).
		Msg("rescan scheduler: policy decision")

	// A required scanner was unavailable. The scan is incomplete, so preserve
	// the current status (never downgrade to clean) and reschedule. Emit
	// SCAN_UNAVAILABLE so the outage is never silent.
	if len(decision.ScanUnavailable) > 0 {
		adapter.AuditScanUnavailable(ctx, s.db, decision, art.ID, "rescan", "", "")
	}
	// The stored status comes from the shared verdict (ADR-023).
	sharedAction, sharedReason := decision.SharedAction()
	if sharedAction == policy.ActionRetryLater {
		s.updateRescanDueAt(art.ID, time.Now().UTC().Add(s.interval))
		return
	}

	// 4b. Refresh SBOM + license metadata. The serve path persists
	// sbom_metadata only on a fresh proxy fetch; without this a rescan would
	// re-run the scanner but leave sbom_metadata.licenses_json stale, so
	// corrected license extraction (e.g. NuGet nuspec → SPDX) would never
	// reach the admin UI or the cache-hit license gate (EvaluateLicensesOnly).
	// Synchronous so the refresh is committed before we return. No-op when no
	// scanner produced SBOM content or no writer is configured.
	if err := adapter.WriteSBOMForResults(ctx, art.ID, results); err != nil {
		log.Warn().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: SBOM metadata refresh failed")
	}

	// 5. Update status + scan results + audit log in a transaction.
	now := time.Now().UTC()

	tx, err := s.db.Beginx()
	if err != nil {
		log.Error().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: failed to begin transaction")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	// Each UPDATE matches only a PENDING_SCAN row, so a hard quarantine
	// written during the rescan is never overwritten.
	switch sharedAction {
	case policy.ActionQuarantine, policy.ActionBlock:
		// Reclassify as quarantined.
		_, err = tx.Exec(
			`UPDATE artifact_status SET status = ?, quarantine_reason = ?, quarantined_at = ?, rescan_due_at = NULL WHERE artifact_id = ? AND status = 'PENDING_SCAN'`,
			string(model.StatusQuarantined), sharedReason, now, art.ID,
		)
		if err != nil {
			log.Error().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: failed to update status to quarantined")
			return
		}

		if err := tx.Commit(); err != nil {
			log.Error().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: commit failed")
			return
		}

		// Persist scan results (outside transaction, non-critical).
		_ = adapter.InsertScanResults(s.db, art.ID, results)

		// Audit log: quarantined (triggers alert automatically via hook).
		_ = adapter.WriteAuditLog(s.db, model.AuditEntry{
			EventType:  model.EventQuarantined,
			ArtifactID: art.ID,
			Reason:     fmt.Sprintf("reclassified during scheduled rescan: %s", sharedReason),
		})

	case policy.ActionAllowWithWarning:
		// Artifact is servable but has warnings — update status to CLEAN with explicit audit trail.
		_, err = tx.Exec(
			`UPDATE artifact_status SET status = ?, quarantine_reason = '', quarantined_at = NULL, rescan_due_at = NULL WHERE artifact_id = ? AND status = 'PENDING_SCAN'`,
			string(model.StatusClean), art.ID,
		)
		if err != nil {
			log.Error().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: failed to update status to clean (allow with warning)")
			return
		}

		if err := tx.Commit(); err != nil {
			log.Error().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: commit failed")
			return
		}

		// Persist scan results (outside transaction, non-critical).
		_ = adapter.InsertScanResults(s.db, art.ID, results)

		// Audit log: allowed with warning (explicit entry for audit trail).
		_ = adapter.WriteAuditLog(s.db, model.AuditEntry{
			EventType:  model.EventAllowedWithWarning,
			ArtifactID: art.ID,
			Reason:     fmt.Sprintf("scheduled rescan: %s", decision.Reason),
		})

	default:
		// ActionAllow: update status to CLEAN (no automatic next rescan).
		_, err = tx.Exec(
			`UPDATE artifact_status SET status = ?, quarantine_reason = '', quarantined_at = NULL, rescan_due_at = NULL WHERE artifact_id = ? AND status = 'PENDING_SCAN'`,
			string(model.StatusClean), art.ID,
		)
		if err != nil {
			log.Error().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: failed to update status to clean")
			return
		}

		if err := tx.Commit(); err != nil {
			log.Error().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: commit failed")
			return
		}

		// Persist scan results (outside transaction, non-critical).
		_ = adapter.InsertScanResults(s.db, art.ID, results)

		// Audit log: scanned.
		_ = adapter.WriteAuditLog(s.db, model.AuditEntry{
			EventType:  model.EventScanned,
			ArtifactID: art.ID,
			Reason:     fmt.Sprintf("scheduled rescan: %s", decision.Reason),
		})
	}
}

// clearRescanDueAt removes the rescan_due_at for an artifact (e.g., evicted from cache).
func (s *RescanScheduler) clearRescanDueAt(artifactID string) {
	_, err := s.db.Exec(
		`UPDATE artifact_status SET rescan_due_at = NULL WHERE artifact_id = ?`,
		artifactID,
	)
	if err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Msg("rescan scheduler: failed to clear rescan_due_at")
	}
}

// hasScanResults reports whether any scanner has stored a result for the
// artifact. The adapter-injected extra-licenses row is not a scan. On a DB
// error it answers true, keeping the default AI-scanner exclusion.
func (s *RescanScheduler) hasScanResults(ctx context.Context, artifactID string) bool {
	var n int
	err := s.db.GetContext(ctx, &n,
		`SELECT COUNT(*) FROM scan_results WHERE artifact_id = ? AND scanner_name <> 'extra-licenses'`, artifactID)
	if err != nil {
		log.Warn().Err(err).Str("artifact", artifactID).Msg("rescan scheduler: counting scan results failed")
		return true
	}
	return n > 0
}

// updateRescanDueAt sets the next rescan time for an artifact.
func (s *RescanScheduler) updateRescanDueAt(artifactID string, next time.Time) {
	_, err := s.db.Exec(
		`UPDATE artifact_status SET rescan_due_at = ? WHERE artifact_id = ?`,
		next, artifactID,
	)
	if err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Msg("rescan scheduler: failed to update rescan_due_at")
	}
}
