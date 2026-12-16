package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
)

// licenseReEvalMu prevents concurrent re-evaluation goroutines from racing.
var licenseReEvalMu sync.Mutex

// licenseQuarantineReasonPrefix is the marker written into quarantine_reason
// when an artifact is quarantined by the license policy re-evaluator. Only
// rows with this prefix are eligible for automatic release when the policy
// changes back to allow the license. Scanner-originated quarantines MUST NOT
// be released by license policy changes.
const licenseQuarantineReasonPrefix = model.SoftLicenseQuarantinePrefix

// Re-evaluation batches: keyset pagination over artifact_status, each batch
// with its own deadline. There is no overall deadline — a large table is
// walked to the end instead of stopping part-way.
const (
	reEvalBatchSize    = 500
	reEvalBatchTimeout = 2 * time.Minute
)

// reEvalBeforeWrite is a test seam: when set, it runs after a row was
// evaluated and before its compare-and-set update.
var reEvalBeforeWrite func(artifactID string)

// reEvalStats summarises one license re-evaluation run.
type reEvalStats struct {
	Evaluated   int
	Quarantined int
	Released    int
	Skipped     int // row changed since it was read, or the license lookup failed
	Errors      int
}

// triggerLicenseReEvaluation asynchronously re-evaluates artifacts against
// the current license policy (see reEvaluateLicenses).
//
// Called from PUT/DELETE on global and project license policy endpoints.
// Uses a mutex to prevent concurrent re-evaluation goroutines from racing.
func (s *Server) triggerLicenseReEvaluation(reason string) {
	if s.policyEngine == nil || s.sbomStore == nil {
		return
	}

	go func() {
		licenseReEvalMu.Lock()
		defer licenseReEvalMu.Unlock()

		log.Info().Str("reason", reason).Msg("license re-evaluation: starting")
		st := s.reEvaluateLicenses(context.Background())
		log.Info().
			Int("evaluated", st.Evaluated).
			Int("quarantined", st.Quarantined).
			Int("released", st.Released).
			Int("skipped", st.Skipped).
			Int("errors", st.Errors).
			Str("reason", reason).
			Msg("license re-evaluation: complete")
	}()
}

// reEvaluateLicenses re-evaluates artifacts against the current (global)
// license policy with EvaluateLicensesOnly. It reads only CLEAN artifacts and
// artifacts in a license soft quarantine, with or without license metadata
// (a strict policy or on_sbom_error=block blocks missing license data, #396).
//
// A blocked CLEAN artifact is quarantined (soft license reason); an allowed
// artifact in a license soft quarantine is released. Scanner quarantines,
// hard quarantines and PENDING_SCAN rows are never touched: a PENDING_SCAN
// row waits for a required scanner, and turning it into a license
// quarantine would let a lax project serve it without that verdict.
//
// It is best-effort; the serve-time license gate is the enforcement. Every
// write is a compare-and-set on the status and reason read by the batch
// query, so a row that changed meanwhile (for example to a hard quarantine)
// is skipped, never overwritten. A fail-closed result from a failed license
// lookup (PolicyResult.LookupFailed) is not persisted.
func (s *Server) reEvaluateLicenses(ctx context.Context) reEvalStats {
	var st reEvalStats
	lastID := ""
	for batch := 1; ; batch++ {
		if ctx.Err() != nil {
			log.Warn().Err(ctx.Err()).Msg("license re-evaluation: stopped")
			return st
		}
		n, done, ok := s.reEvaluateBatch(ctx, &lastID, &st)
		if !ok {
			return st
		}
		log.Debug().Int("batch", batch).Int("rows", n).Int("evaluated", st.Evaluated).
			Str("last_id", lastID).Msg("license re-evaluation: batch done")
		if done {
			return st
		}
	}
}

// reEvalRow is one row read by the re-evaluation batch query.
type reEvalRow struct {
	ArtifactID       string  `db:"artifact_id"`
	Status           string  `db:"status"`
	QuarantineReason *string `db:"quarantine_reason"`
	LicensesJSON     string  `db:"licenses_json"`
}

// reEvaluateBatch processes the next batch after *lastID. It returns the
// number of rows read, whether this was the last batch, and false when the
// batch query failed.
func (s *Server) reEvaluateBatch(parent context.Context, lastID *string, st *reEvalStats) (int, bool, bool) {
	ctx, cancel := context.WithTimeout(parent, reEvalBatchTimeout)
	defer cancel()

	var rows []reEvalRow
	err := s.db.SelectContext(ctx, &rows,
		`SELECT a.artifact_id, a.status, a.quarantine_reason, COALESCE(s.licenses_json, '[]') AS licenses_json
		 FROM artifact_status a
		 LEFT JOIN sbom_metadata s ON a.artifact_id = s.artifact_id
		 WHERE (a.status = ?
		        OR (a.status = ? AND a.quarantine_reason LIKE ?))
		   AND a.artifact_id > ?
		 ORDER BY a.artifact_id
		 LIMIT ?`,
		string(model.StatusClean), string(model.StatusQuarantined), licenseQuarantineReasonPrefix+"%",
		*lastID, reEvalBatchSize)
	if err != nil {
		log.Error().Err(err).Str("after", *lastID).Msg("license re-evaluation: batch query failed")
		return 0, true, false
	}
	for _, r := range rows {
		if ctx.Err() != nil {
			// Batch deadline: the next batch resumes after the last row done.
			log.Warn().Str("after", *lastID).Msg("license re-evaluation: batch deadline, continuing with the next batch")
			return len(rows), false, true
		}
		*lastID = r.ArtifactID
		st.Evaluated++
		s.reEvaluateRow(ctx, r, st)
	}
	return len(rows), len(rows) < reEvalBatchSize, true
}

// reEvaluateRow evaluates one row and applies a compare-and-set update.
func (s *Server) reEvaluateRow(ctx context.Context, r reEvalRow, st *reEvalStats) {
	result := s.policyEngine.EvaluateLicensesOnly(ctx, r.ArtifactID)
	if result.LookupFailed {
		st.Skipped++
		return
	}
	readReason := ""
	if r.QuarantineReason != nil {
		readReason = *r.QuarantineReason
	}

	switch {
	case result.Action == policy.ActionBlock && r.Status == string(model.StatusClean):
		// Only CLEAN rows: a PENDING_SCAN row still waits for a required
		// scanner, and a license quarantine would let a lax project's
		// license check serve it without that verdict.
		if reEvalBeforeWrite != nil {
			reEvalBeforeWrite(r.ArtifactID)
		}
		qReason := fmt.Sprintf("%s %s", licenseQuarantineReasonPrefix, result.Reason)
		res, err := s.db.ExecContext(ctx,
			`UPDATE artifact_status SET status = ?, quarantine_reason = ?, quarantined_at = ?
			 WHERE artifact_id = ? AND status = ? AND COALESCE(quarantine_reason, '') = ?`,
			string(model.StatusQuarantined), qReason, time.Now().UTC(),
			r.ArtifactID, r.Status, readReason,
		)
		if !s.casApplied(res, err, r.ArtifactID, "quarantine", st) {
			return
		}
		_ = adapter.WriteAuditLog(s.db, model.AuditEntry{
			EventType:  model.EventLicenseBlocked,
			ArtifactID: r.ArtifactID,
			Reason:     fmt.Sprintf("license re-evaluation: %s", result.Reason),
		})
		st.Quarantined++

	case result.Action == policy.ActionAllow && r.Status == string(model.StatusQuarantined):
		// ONLY release a quarantine written BY LICENSE POLICY (not by a scanner).
		if !strings.HasPrefix(readReason, licenseQuarantineReasonPrefix) {
			return
		}
		if reEvalBeforeWrite != nil {
			reEvalBeforeWrite(r.ArtifactID)
		}
		res, err := s.db.ExecContext(ctx,
			`UPDATE artifact_status SET status = ?, quarantine_reason = '', quarantined_at = NULL
			 WHERE artifact_id = ? AND status = ? AND COALESCE(quarantine_reason, '') = ?`,
			string(model.StatusClean), r.ArtifactID, r.Status, readReason,
		)
		if !s.casApplied(res, err, r.ArtifactID, "release", st) {
			return
		}
		var licenses []string
		_ = json.Unmarshal([]byte(r.LicensesJSON), &licenses)
		_ = adapter.WriteAuditLog(s.db, model.AuditEntry{
			EventType:  model.EventServed, // reuse SERVED as "released by policy change"
			ArtifactID: r.ArtifactID,
			Reason:     fmt.Sprintf("license re-evaluation: released — licenses %v now allowed", licenses),
		})
		st.Released++
	}
}

// casApplied reports whether a compare-and-set update changed the row; it
// counts an error or a lost race (0 rows: the row changed since it was read).
func (s *Server) casApplied(res sql.Result, err error, artifactID, op string, st *reEvalStats) bool {
	if err != nil {
		log.Error().Err(err).Str("artifact_id", artifactID).Msgf("license re-evaluation: %s failed", op)
		st.Errors++
		return false
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		log.Info().Str("artifact_id", artifactID).Msgf("license re-evaluation: %s skipped, status changed since read", op)
		st.Skipped++
		return false
	}
	return true
}
