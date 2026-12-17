// Package scheduler implements background scheduling for artifact rescans.
package scheduler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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
	Attempts    int    `db:"rescan_attempts"`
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
	// Tick at the shortest retry delay, so a row pushed back after a failed
	// attempt is retried on time. A tick with nothing due is one SELECT.
	ticker := time.NewTicker(s.retryDelay())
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

// maxCycleBatches bounds the work of one cycle to maxCycleBatches*batchSize
// rows; the rest wait for the next tick.
const maxCycleBatches = 5

// runCycle processes the artifacts due for rescan, batchSize at a time and
// at most maxCycleBatches batches. Batches are read in artifact-ID order
// after the last ID of the previous batch: a row that stays PENDING_SCAN
// after its attempt (scan error, cache miss, retry later) neither repeats
// within the cycle nor hides the rows after it.
// A cancelled ctx (Stop) ends the cycle before the next row and the next
// batch; a cache read, scan or policy evaluation it cuts off writes nothing.
func (s *RescanScheduler) runCycle(ctx context.Context) {
	total := 0
	afterID := ""
	dueBy := time.Now().UTC()
	for batches := 0; batches < maxCycleBatches && ctx.Err() == nil; batches++ {
		artifacts, err := s.selectArtifacts(ctx, afterID, dueBy)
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
// (PENDING_SCAN) that are due by dueBy (rescan_due_at NULL or not later) and
// have an ID greater than afterID ("" starts at the first), in ID order. A
// row that failed its last attempt carries a later rescan_due_at (see
// backoffDelay), so it is not retried on every cycle. Only queued rescans are
// processed; automatic periodic rescans of CLEAN/SUSPICIOUS artifacts are not
// performed.
func (s *RescanScheduler) selectArtifacts(ctx context.Context, afterID string, dueBy time.Time) ([]artifactRow, error) {
	var rows []artifactRow
	err := s.db.SelectContext(ctx, &rows,
		`SELECT a.id, a.ecosystem, a.name, a.version, a.sha256, a.storage_path, a.size_bytes, a.upstream_url, s.rescan_attempts
		 FROM artifacts a
		 JOIN artifact_status s ON a.id = s.artifact_id
		 WHERE s.status = 'PENDING_SCAN' AND a.id > ?
		   AND (s.rescan_due_at IS NULL OR s.rescan_due_at <= ?)
		 ORDER BY a.id
		 LIMIT ?`,
		afterID, dueBy, s.batchSize,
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
			// Artifact evicted from cache: only a fresh fetch can scan it
			// again, so check back after a full interval.
			log.Warn().Str("artifact", art.ID).Msg("rescan scheduler: artifact not in cache, skipping")
			s.updateRescanDueAt(art.ID, time.Now().UTC().Add(s.interval))
			return
		}
		// A remote backend (S3, Azure Blob, GCS) answers a cancelled read
		// with the context error. A shutdown is not a storage outage.
		if ctx.Err() != nil {
			log.Info().Str("artifact", art.ID).Msg("rescan scheduler: cancelled during cache read, leaving the row pending")
			return
		}
		log.Error().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: cache get error, skipping")
		s.auditFirstFailure(ctx, art, "cache", err)
		s.recordFailure(art)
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
		// Licenses an adapter found outside the scanners (Maven effective
		// POM, Go module zip) and stored as licenses-only sbom_metadata. A
		// fresh fetch passes them as ExtraLicenses; the rescan rebuilds them
		// from the stored row so the license policy sees the same input.
		ExtraLicenses: s.storedExtraLicenses(ctx, art.ID),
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
	// A cancel (scheduler Stop) cuts the scan off: the scanners that did not
	// finish report the context error, and a best-effort one would fail open
	// to CLEAN. A shutdown is not a scanner outage and not a verdict, so
	// write nothing: the row stays PENDING_SCAN with its attempt count, and
	// the next cycle scans it again.
	if ctx.Err() != nil {
		log.Info().Str("artifact", art.ID).Msg("rescan scheduler: cancelled during scan, leaving the row pending")
		return
	}
	if scanErr != nil {
		log.Error().Err(scanErr).Str("artifact", art.ID).Msg("rescan scheduler: scan error, preserving current status")
		s.auditFirstFailure(ctx, art, scanner.EngineScannerName, scanErr)
		s.recordFailure(art)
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
	// A cancel during evaluation cuts off its ctx-bound lookups (overrides,
	// license policy, AI triage), and a cut-off lookup maps to allow or
	// quarantine. Write nothing; the next cycle evaluates the row again.
	if ctx.Err() != nil {
		log.Info().Str("artifact", art.ID).Msg("rescan scheduler: cancelled during policy evaluation, leaving the row pending")
		return
	}

	log.Info().
		Str("artifact", art.ID).
		Str("action", string(decision.Action)).
		Str("reason", decision.Reason).
		Msg("rescan scheduler: policy decision")

	// A required scanner was unavailable. The scan is incomplete, so preserve
	// the current status (never downgrade to clean) and reschedule. Emit
	// SCAN_UNAVAILABLE so the outage is never silent, but only on the first
	// failed attempt of the row: audit_log is append-only, and a retry every
	// few minutes during a long outage would flood it.
	sharedAction, sharedReason := decision.SharedAction()
	if len(decision.ScanUnavailable) > 0 && (sharedAction != policy.ActionRetryLater || art.Attempts == 0) {
		adapter.AuditScanUnavailable(ctx, s.db, decision, art.ID, "rescan", "", "")
	}
	// The stored status comes from the shared verdict (ADR-023).
	if sharedAction == policy.ActionRetryLater {
		s.recordFailure(art)
		return
	}

	// 5. Update the status, then (only when this rescan wrote it) the SBOM
	// metadata, scan results and audit row. Each UPDATE matches only a
	// PENDING_SCAN row, so a status another replica or path wrote meanwhile
	// (a hard quarantine, a fresh fetch, another rescan) is never
	// overwritten; RowsAffected tells whether this rescan owns the outcome.
	now := time.Now().UTC()
	var (
		update string
		args   []any
		event  model.EventType
		reason string
	)
	switch sharedAction {
	case policy.ActionQuarantine, policy.ActionBlock:
		update = `UPDATE artifact_status SET status = ?, quarantine_reason = ?, quarantined_at = ?, rescan_due_at = NULL, rescan_attempts = 0 WHERE artifact_id = ? AND status = 'PENDING_SCAN'`
		args = []any{string(model.StatusQuarantined), sharedReason, now, art.ID}
		event = model.EventQuarantined
		reason = fmt.Sprintf("reclassified during scheduled rescan: %s", sharedReason)
	case policy.ActionAllowWithWarning:
		update = `UPDATE artifact_status SET status = ?, quarantine_reason = '', quarantined_at = NULL, rescan_due_at = NULL, rescan_attempts = 0 WHERE artifact_id = ? AND status = 'PENDING_SCAN'`
		args = []any{string(model.StatusClean), art.ID}
		event = model.EventAllowedWithWarning
		reason = fmt.Sprintf("scheduled rescan: %s", decision.Reason)
	default:
		update = `UPDATE artifact_status SET status = ?, quarantine_reason = '', quarantined_at = NULL, rescan_due_at = NULL, rescan_attempts = 0 WHERE artifact_id = ? AND status = 'PENDING_SCAN'`
		args = []any{string(model.StatusClean), art.ID}
		event = model.EventScanned
		reason = fmt.Sprintf("scheduled rescan: %s", decision.Reason)
	}

	res, err := s.db.Exec(update, args...)
	if err != nil {
		log.Error().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: failed to update status")
		return
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		log.Info().Str("artifact", art.ID).
			Msg("rescan scheduler: status changed during the rescan, keeping it (no results or audit written)")
		return
	}

	// Refresh SBOM + license metadata. The serve path persists sbom_metadata
	// only on a fresh proxy fetch; without this a rescan would re-run the
	// scanner but leave sbom_metadata.licenses_json stale, so corrected license
	// extraction (e.g. NuGet nuspec → SPDX) would never reach the admin UI or
	// the cache-hit license gate (EvaluateLicensesOnly). No-op when no scanner
	// produced SBOM content or no writer is configured.
	if err := adapter.WriteSBOMForResults(ctx, art.ID, results); err != nil {
		log.Warn().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: SBOM metadata refresh failed")
	}
	// Persist scan results (non-critical).
	_ = adapter.InsertScanResults(s.db, art.ID, results)
	// A QUARANTINED row triggers an alert automatically via the audit hook.
	_ = adapter.WriteAuditLog(s.db, model.AuditEntry{
		EventType:  event,
		ArtifactID: art.ID,
		Reason:     reason,
	})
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

// storedExtraLicenses returns the adapter-found licenses of the artifact:
// the licenses_json of a licenses-only sbom_metadata row (written by
// adapter.TriggerAsyncLicenseWrite for the Maven effective POM and Go module
// zips). Nil when there is none or it cannot be read.
func (s *RescanScheduler) storedExtraLicenses(ctx context.Context, artifactID string) []string {
	var raw string
	err := s.db.GetContext(ctx, &raw,
		`SELECT licenses_json FROM sbom_metadata WHERE artifact_id = ? AND format = 'licenses-only'`, artifactID)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Warn().Err(err).Str("artifact", artifactID).Msg("rescan scheduler: reading stored licenses failed")
		}
		return nil
	}
	var licenses []string
	if err := json.Unmarshal([]byte(raw), &licenses); err != nil {
		log.Warn().Err(err).Str("artifact", artifactID).Msg("rescan scheduler: stored licenses are not a JSON list")
		return nil
	}
	return licenses
}

// maxRetryDelay is the wait after the first failed rescan attempt (scanner
// outage, scan or cache error). rescan.interval defaults to 24h; a row queued
// with a blocking reason must not wait that long because the bridge was not
// ready during one cycle.
const maxRetryDelay = 5 * time.Minute

// retryDelay is the wait after the first failed attempt:
// min(rescan.interval, maxRetryDelay).
func (s *RescanScheduler) retryDelay() time.Duration {
	if s.interval < maxRetryDelay {
		return s.interval
	}
	return maxRetryDelay
}

// maxBackoffDelay caps the backoff, so a row unblocks within about an hour
// after a long outage ends, whatever rescan.interval is.
const maxBackoffDelay = time.Hour

// backoffDelay is the wait after the attempts-th consecutive failure:
// retryDelay doubled per earlier failure, capped at
// min(rescan.interval, maxBackoffDelay).
func (s *RescanScheduler) backoffDelay(attempts int) time.Duration {
	limit := min(s.interval, maxBackoffDelay)
	d := s.retryDelay()
	for i := 1; i < attempts && d < limit; i++ {
		d *= 2
	}
	return min(d, limit)
}

// auditFirstFailure writes SCAN_UNAVAILABLE for a rescan that failed before
// a policy decision (scan-engine or cache error), on the first failed
// attempt of the row only: audit_log is append-only.
func (s *RescanScheduler) auditFirstFailure(ctx context.Context, art artifactRow, component string, cause error) {
	if art.Attempts != 0 {
		return
	}
	meta, err := json.Marshal(struct {
		Scanner string `json:"scanner"`
		Kind    string `json:"kind"`
		Path    string `json:"path"`
	}{component, "retryable", "rescan"})
	if err != nil {
		return
	}
	_ = adapter.WriteAuditLogCtx(ctx, s.db, model.AuditEntry{
		EventType:    model.EventScanUnavailable,
		ArtifactID:   art.ID,
		Reason:       fmt.Sprintf("rescan failed, retrying with backoff: %v", cause),
		MetadataJSON: string(meta),
	})
}

// recordFailure counts a failed attempt and reschedules the row after
// backoffDelay. The UPDATE matches the attempt count read at selection, so
// a reset written meanwhile (manual rescan, fresh fetch) is kept.
func (s *RescanScheduler) recordFailure(art artifactRow) {
	attempts := art.Attempts + 1
	_, err := s.db.Exec(
		`UPDATE artifact_status SET rescan_attempts = ?, rescan_due_at = ?
		 WHERE artifact_id = ? AND status = 'PENDING_SCAN' AND rescan_attempts = ?`,
		attempts, time.Now().UTC().Add(s.backoffDelay(attempts)), art.ID, art.Attempts,
	)
	if err != nil {
		log.Error().Err(err).Str("artifact", art.ID).Msg("rescan scheduler: failed to record failed attempt")
	}
}

// updateRescanDueAt sets the next rescan time for a pending artifact.
func (s *RescanScheduler) updateRescanDueAt(artifactID string, next time.Time) {
	_, err := s.db.Exec(
		`UPDATE artifact_status SET rescan_due_at = ? WHERE artifact_id = ? AND status = 'PENDING_SCAN'`,
		next, artifactID,
	)
	if err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Msg("rescan scheduler: failed to update rescan_due_at")
	}
}
