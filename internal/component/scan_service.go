package component

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/rs/zerolog/log"
)

// ScanServiceConfig holds runtime configuration for the scan service.
type ScanServiceConfig struct {
	SBOMLimits SBOMLimits
}

func (c ScanServiceConfig) withDefaults() ScanServiceConfig {
	if c.SBOMLimits.MaxBytes == 0 {
		c.SBOMLimits = DefaultSBOMLimits()
	}
	return c
}

// AuditWriter is the contract for emitting audit_log rows. Decoupled here so the
// scan service can be tested without pulling in the alerter.
type AuditWriter interface {
	WriteVulnEvent(ctx context.Context, entry model.AuditEntry) error
}

// ScannerInvoker is the contract for invoking the manifest scanners on a stored SBOM.
// In Phase 1 this stays a stub that returns no findings; Phase 2 replaces with a real
// implementation rooted at internal/scanner/manifest.
type ScannerInvoker interface {
	Scan(ctx context.Context, run *ScanRun, sbom []byte) (*ScanResult, error)
}

// AnomalyEvaluator is the optional contract used post-commit to surface 3σ CVE-count
// spikes against a Component's baseline. Implemented by ai.AnomalyDetector. Nil-safe.
type AnomalyEvaluator interface {
	Evaluate(ctx context.Context, componentID, runID int64, currentCriticalHigh int64) error
}

// ScanResult is the post-aggregation, post-suppression output of the scanner pipeline.
type ScanResult struct {
	Findings      []*ScanFinding
	ScannerStatus map[string]string
	// CompleteFindings names the scanners whose status is not "ok" but whose
	// finding set is complete (only details such as severity are missing). A
	// non-ok scanner absent from it may have missed findings. Not persisted.
	CompleteFindings map[string]bool
	ComponentCount   int64
	CriticalCount    int64
	HighCount        int64
	MediumCount      int64
	LowCount         int64
}

// scanServiceImpl implements ScanService.
type scanServiceImpl struct {
	cfg       ScanServiceConfig
	db        *config.GateDB
	store     *Store
	blob      cache.BlobStore
	scanner   ScannerInvoker
	audit     AuditWriter
	deltaFunc func(ctx context.Context, run *ScanRun, prev *ScanRun, current []*ScanFinding) (newCritical, newHigh int64, alerts []model.AuditEntry, err error)
	anomaly   AnomalyEvaluator
}

// ScanServiceDeps wires the scan service to its collaborators.
type ScanServiceDeps struct {
	DB      *config.GateDB
	Store   *Store
	Blob    cache.BlobStore
	Scanner ScannerInvoker // optional; nil = no-op (Phase 1 default)
	Audit   AuditWriter
	// DeltaFunc computes the delta vs the previous successful run; nil = no delta.
	DeltaFunc func(ctx context.Context, run *ScanRun, prev *ScanRun, current []*ScanFinding) (int64, int64, []model.AuditEntry, error)
	// Anomaly is the optional 3σ baseline evaluator (AI feature). Nil = skip.
	Anomaly AnomalyEvaluator
}

// NewScanService constructs a ScanService.
func NewScanService(cfg ScanServiceConfig, deps ScanServiceDeps) ScanService {
	return &scanServiceImpl{
		cfg:       cfg.withDefaults(),
		db:        deps.DB,
		store:     deps.Store,
		blob:      deps.Blob,
		scanner:   deps.Scanner,
		audit:     deps.Audit,
		deltaFunc: deps.DeltaFunc,
		anomaly:   deps.Anomaly,
	}
}

// Submit ingests an SBOM stream and inserts a pending scan_run row.
func (s *scanServiceImpl) Submit(ctx context.Context, componentID int64, sbom io.Reader, sizeHint int64, contentType, trigger, byEmail string) (*ScanRun, error) {
	if err := ValidateContentType(contentType); err != nil {
		return nil, err
	}
	body, err := ReadAllLimited(sbom, s.cfg.SBOMLimits.MaxBytes)
	if err != nil {
		return nil, err
	}
	componentCount, err := ValidateSBOMStructure(body, s.cfg.SBOMLimits)
	if err != nil {
		return nil, err
	}
	_ = componentCount // count is recomputed by the scanner pipeline

	// Compute SHA-256 of the canonical body for tamper detection.
	sum := sha256.Sum256(body)
	sha := hex.EncodeToString(sum[:])

	// Insert pending scan_run row first; we need the id for the blob path.
	run, err := s.store.CreateScanRun(ctx, componentID, trigger, "", sha, "cyclonedx-json", int64(len(body)))
	if err != nil {
		return nil, err
	}
	return s.storeRunSBOM(ctx, run, body, trigger, byEmail)
}

// Replay re-submits the SBOM of sourceRunID as a new pending run of
// componentID; see ScanService.Replay. The body is read through GetSBOM, so
// its SHA-256 is re-verified against scan_runs.sbom_sha256 (an integrity
// violation is marked and audited there) before anything is created.
//
// A done run above last_scan_id (left by a failed pointer update before
// PublishScanRun made the two writes atomic) is healed first: the pointer
// moves to the newest done run and that run is replayed instead of
// sourceRunID. Without the heal every replay of such a component returned
// ErrReplaySuperseded, forever (#423).
func (s *scanServiceImpl) Replay(ctx context.Context, componentID, sourceRunID int64, trigger, byEmail string) (*ScanRun, error) {
	pointer, healed, err := s.store.HealLastScanID(ctx, componentID)
	if err != nil {
		return nil, err
	}
	if healed && pointer != nil && *pointer != sourceRunID {
		log.Warn().Int64("component_id", componentID).Int64("stale_last_scan_id", sourceRunID).
			Int64("last_scan_id", *pointer).
			Msg("scan_service: last_scan_id lagged behind a done run, advanced it and replaying the newest run")
		sourceRunID = *pointer
	}
	source, err := s.store.GetScanRun(ctx, sourceRunID)
	if err != nil {
		return nil, err
	}
	if source.ComponentID != componentID {
		return nil, fmt.Errorf("scan_service: run %d does not belong to component %d", sourceRunID, componentID)
	}
	body, err := s.GetSBOM(ctx, sourceRunID)
	if err != nil {
		return nil, err
	}
	if _, err := ValidateSBOMStructure(body, s.cfg.SBOMLimits); err != nil {
		return nil, err
	}
	run, err := s.store.CreateReplayScanRun(ctx, componentID, sourceRunID, trigger, "", source.SBOMSHA256, "cyclonedx-json", int64(len(body)))
	if err != nil {
		return nil, err
	}
	return s.storeRunSBOM(ctx, run, body, trigger, byEmail)
}

// storeRunSBOM writes the SBOM blob of a freshly created pending run, records
// its path, and audit-logs the upload.
func (s *scanServiceImpl) storeRunSBOM(ctx context.Context, run *ScanRun, body []byte, trigger, byEmail string) (*ScanRun, error) {
	blobPath := fmt.Sprintf("sboms/components/%d/runs/%d.json", run.ComponentID, run.ID)
	if err := s.blob.PutBlob(ctx, blobPath, body); err != nil {
		return nil, fmt.Errorf("scan_service: blob put: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE scan_runs SET sbom_blob_path = ? WHERE id = ?`, blobPath, run.ID); err != nil {
		return nil, fmt.Errorf("scan_service: update blob path: %w", err)
	}
	run.SBOMBlobPath = blobPath

	// Audit-log the upload.
	if s.audit != nil {
		_ = s.audit.WriteVulnEvent(ctx, model.AuditEntry{
			EventType:   model.EventSBOMUploaded,
			ComponentID: ptrInt64(run.ComponentID),
			ScanRunID:   ptrInt64(run.ID),
			UserEmail:   byEmail,
			Reason:      fmt.Sprintf("trigger=%s sha=%s size=%d", trigger, run.SBOMSHA256[:12], len(body)),
		})
	}
	return run, nil
}

// Run executes the scan synchronously: fetches the SBOM blob, invokes the scanner
// pipeline, persists findings and counters, computes delta. When the scanner is nil
// (Phase 1 wiring), the run is closed with zero findings.
func (s *scanServiceImpl) Run(ctx context.Context, runID int64) error {
	run, err := s.store.GetScanRun(ctx, runID)
	if err != nil {
		return err
	}
	if run.Status != StatusPending {
		return nil // idempotent
	}
	if err := s.markRunning(ctx, run); err != nil {
		return err
	}

	body, err := s.blob.GetBlob(ctx, run.SBOMBlobPath)
	if err != nil {
		return s.failRun(ctx, run, fmt.Sprintf("fetch blob: %v", err))
	}
	// Re-verify SHA-256 to catch on-disk tampering between Submit and Run.
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != run.SBOMSHA256 {
		_ = s.store.MarkIntegrityViolated(ctx, run.ID)
		return s.failRun(ctx, run, "sbom integrity violation")
	}

	var result *ScanResult
	if s.scanner != nil {
		result, err = s.scanner.Scan(ctx, run, body)
		if err != nil {
			log.Warn().Err(err).Int64("run_id", run.ID).Msg("scan_service: scanner failure (fail-open)")
			result = &ScanResult{ScannerStatus: map[string]string{"engine": "error: " + err.Error()}}
		}
	} else {
		result = &ScanResult{ScannerStatus: map[string]string{"engine": "noop"}}
	}

	// The previous done run, looked up once: the carry-forward and the delta must
	// compare against the same predecessor. A component's first scan has none.
	prev, prevErr := s.store.FindPreviousSuccessfulRun(ctx, run.ComponentID, run.ID)
	if errors.Is(prevErr, sql.ErrNoRows) {
		prev, prevErr = nil, nil
	}
	if prevErr != nil {
		log.Warn().Err(prevErr).Int64("run_id", run.ID).Msg("scan_service: previous run lookup")
	}

	// A scanner that errored or timed out must not make its findings look resolved:
	// keep the previous run's findings it contributed to (see carry_forward.go).
	if prevErr == nil && prev != nil {
		s.carryForwardDegraded(ctx, run, prev, result, body)
	}

	// Apply existing active ignores to the just-collected findings.
	if err := s.applyExistingIgnores(ctx, run, result); err != nil {
		log.Warn().Err(err).Msg("scan_service: applying ignores")
	}

	// Persist findings.
	for _, f := range result.Findings {
		f.ScanRunID = run.ID
		f.ComponentID = run.ComponentID
	}
	if err := s.store.InsertFindings(ctx, result.Findings); err != nil {
		return s.failRun(ctx, run, fmt.Sprintf("insert findings: %v", err))
	}

	// Recompute denormalized severity counts after suppression.
	var crit, high, med, low int64
	for _, f := range result.Findings {
		if f.IsSuppressed {
			continue
		}
		switch f.Severity {
		case SeverityCritical:
			crit++
		case SeverityHigh:
			high++
		case SeverityMedium:
			med++
		case SeverityLow:
			low++
		}
	}

	// Delta vs previous run. A component's first scan has no previous run: the
	// delta runs against an empty set, so every unsuppressed CRITICAL/HIGH finding
	// counts as new and trips `shdg --fail-on` (#424). Only a failed lookup skips it.
	var newCritical, newHigh int64
	var alerts []model.AuditEntry
	if s.deltaFunc != nil && prevErr == nil {
		newCritical, newHigh, alerts, err = s.deltaFunc(ctx, run, prev, result.Findings)
		if err != nil {
			log.Warn().Err(err).Msg("scan_service: delta compute")
		}
	}

	// Done status and last_scan_id in one transaction (#423): a done run never
	// sits above the pointer, which would block every later replay.
	if err := s.store.PublishScanRun(ctx, run.ComponentID, run.ID,
		result.ScannerStatus,
		crit, high, med, low,
		newCritical, newHigh, result.ComponentCount); err != nil {
		if errors.Is(err, ErrScanRunTerminal) {
			// The row was closed under us — in practice reaped by the stale-run reaper
			// after this scan outlived the threshold. The reap already made the
			// component rescan-eligible, so another run may be in flight for it.
			// Publishing now would clear the reaper's error_message, advance
			// last_scan_id onto a run nobody was waiting for, and let two runs compute
			// their delta against the same predecessor — a spurious
			// scan.new_critical alert. Leave the findings in place as evidence and
			// stop here.
			log.Warn().
				Int64("run_id", run.ID).
				Int64("component_id", run.ComponentID).
				Msg("scan_service: run finished after it was closed elsewhere, results not published")
		}
		return err
	}
	// Refresh the package inventory from the SHA-verified body so the artifact
	// list never reads SBOM blobs. Informational only: failures are non-fatal.
	// Only the component's newest run writes it: an older run finishing late is
	// skipped (PublishScanRun above did not move the pointer to it).
	if pkgs, invErr := PackageRefsFromSBOM(body); invErr != nil {
		log.Warn().Err(invErr).Int64("run_id", run.ID).Msg("scan_service: package inventory parse")
	} else if applied, invErr := s.store.ReplaceComponentPackages(ctx, run.ComponentID, run.ID, pkgs); invErr != nil {
		log.Warn().Err(invErr).Int64("run_id", run.ID).Msg("scan_service: package inventory write")
	} else if !applied {
		log.Info().Int64("run_id", run.ID).Int64("component_id", run.ComponentID).
			Msg("scan_service: package inventory skipped, a newer run already published")
	}

	// Emit alerts out-of-band.
	if s.audit != nil {
		for _, a := range alerts {
			a.ComponentID = ptrInt64(run.ComponentID)
			a.ScanRunID = ptrInt64(run.ID)
			_ = s.audit.WriteVulnEvent(ctx, a)
		}
	}

	// 3σ anomaly evaluation against the BaselineDays-window baseline. Errors are
	// non-fatal — the run already succeeded and the AI surface is opt-in.
	if s.anomaly != nil {
		if evalErr := s.anomaly.Evaluate(ctx, run.ComponentID, run.ID, crit+high); evalErr != nil {
			log.Warn().Err(evalErr).Int64("run_id", run.ID).Msg("scan_service: anomaly evaluate")
		}
	}
	return nil
}

// markRunning transitions a pending run to 'running'.
//
// The status predicate is the third and last of the three writes that make a reap final.
// Between Run's GetScanRun — which read the row as 'pending' — and this UPDATE, the
// stale-run reaper can close the row. A blind write would resurrect it to 'running', the
// scan would then complete and publish normally, and the component would be left with
// status='done' next to error_message='reaped: stuck in pending'. Worse, the reap already
// made the component rescan-eligible, so a second run may be in flight for it.
//
// Returns ErrScanRunTerminal when the row was closed underneath us; the caller stops
// without touching it, leaving the reaper's diagnosis in place.
func (s *scanServiceImpl) markRunning(ctx context.Context, run *ScanRun) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE scan_runs SET status = 'running' WHERE id = ? AND status = 'pending'`, run.ID)
	if err != nil {
		return fmt.Errorf("scan_service: starting run %d: %w", run.ID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("scan_service: rows affected for run %d: %w", run.ID, err)
	}
	if affected == 0 {
		log.Warn().
			Int64("run_id", run.ID).
			Int64("component_id", run.ComponentID).
			Msg("scan_service: run was closed before it could start, not executed")
		return fmt.Errorf("scan_service: starting run %d: %w", run.ID, ErrScanRunTerminal)
	}
	return nil
}

// failRun transitions the run to failed and writes a scan_run_failed audit row.
//
// Carries the same status predicate as UpdateScanRunStatus, for the same reason: a run
// the stale-run reaper already closed must keep the reaper's diagnosis rather than have
// it overwritten by whatever this scan tripped over on its way out. The audit row is
// written only when the transition actually happened — audit_log is append-only
// (CLAUDE.md invariant 5), so a second scan_run_failed row for a run that was already
// failed could never be cleaned up afterwards.
func (s *scanServiceImpl) failRun(ctx context.Context, run *ScanRun, reason string) error {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx,
		`UPDATE scan_runs SET status = 'failed', finished_at = ?, error_message = ?
		 WHERE id = ? AND status IN ('pending', 'running')`,
		now, reason, run.ID)
	if err != nil {
		return fmt.Errorf("scan_service: failing run %d: %w", run.ID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("scan_service: rows affected for run %d: %w", run.ID, err)
	}
	if affected == 0 {
		log.Warn().
			Int64("run_id", run.ID).
			Int64("component_id", run.ComponentID).
			Str("reason", reason).
			Msg("scan_service: run failed after it was closed elsewhere, status left as found")
		return fmt.Errorf("scan_service: failing run %d: %w", run.ID, ErrScanRunTerminal)
	}
	if s.audit != nil {
		_ = s.audit.WriteVulnEvent(ctx, model.AuditEntry{
			EventType:   model.EventScanRunFailed,
			ComponentID: ptrInt64(run.ComponentID),
			ScanRunID:   ptrInt64(run.ID),
			Reason:      reason,
		})
	}
	return nil
}

func (s *scanServiceImpl) applyExistingIgnores(ctx context.Context, run *ScanRun, result *ScanResult) error {
	mapping, err := s.store.FindActiveIgnoresForRun(ctx, run.ID)
	if err != nil {
		return err
	}
	if len(mapping) == 0 || len(result.Findings) == 0 {
		return nil
	}
	for _, f := range result.Findings {
		// Version-pinned ignore first, per-package ignore second. The unique index on
		// cve_ignores(component_id, cve_id, package_name) allows only one active ignore
		// per package, so at most one of the two keys is ever present — the ordering is
		// belt and braces, not a precedence rule anyone can exploit.
		id, ok := mapping[IgnoreKey{CVEID: f.CVEID, PackageName: f.PackageName, PackageVersion: f.PackageVersion}]
		if !ok {
			id, ok = mapping[IgnoreKey{CVEID: f.CVEID, PackageName: f.PackageName}]
		}
		if ok {
			f.IsSuppressed = true
			f.SuppressedBy = ptrInt64(id)
		}
	}
	return nil
}

// Get returns a scan run.
func (s *scanServiceImpl) Get(ctx context.Context, runID int64) (*ScanRun, error) {
	return s.store.GetScanRun(ctx, runID)
}

// ListByComponent returns recent runs for a component, optionally paginated
// via a keyset cursor on scan_runs.id (DESC).
func (s *scanServiceImpl) ListByComponent(ctx context.Context, componentID int64, cursor int64, limit int) ([]*ScanRun, error) {
	return s.store.ListScanRunsByComponent(ctx, componentID, cursor, limit)
}

// GetSBOM returns the raw SBOM bytes from BlobStore. Verifies SHA-256 on read.
func (s *scanServiceImpl) GetSBOM(ctx context.Context, runID int64) ([]byte, error) {
	run, err := s.store.GetScanRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	if run.IntegrityViolated {
		return nil, fmt.Errorf("scan_service: sbom integrity violated for run %d", runID)
	}
	body, err := s.blob.GetBlob(ctx, run.SBOMBlobPath)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != run.SBOMSHA256 {
		_ = s.store.MarkIntegrityViolated(ctx, runID)
		return nil, fmt.Errorf("scan_service: sbom integrity violation on download")
	}
	return body, nil
}

// Findings returns all findings for a run.
func (s *scanServiceImpl) Findings(ctx context.Context, runID int64) ([]*ScanFinding, error) {
	return s.store.FindingsByRun(ctx, runID)
}

func ptrInt64(v int64) *int64 { return &v }
