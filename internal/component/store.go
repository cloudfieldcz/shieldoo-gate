package component

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// Store is the data-access layer for components, scan_runs, scan_findings, cve_ignores.
type Store struct {
	db *config.GateDB

	// inventoryChunk is the most component_packages rows one
	// ReplaceComponentPackages transaction touches (0 = defaultInventoryChunk).
	inventoryChunk int
	// afterInventoryChunk, when set, runs after each committed inventory chunk
	// transaction. Test hook only.
	afterInventoryChunk func()
}

// NewStore constructs a Store backed by the provided GateDB.
func NewStore(db *config.GateDB) *Store {
	return &Store{db: db}
}

// componentColumns is the canonical SELECT projection for the components table.
const componentColumns = `id, project_id, name,
	COALESCE(display_name, '') AS display_name,
	COALESCE(description, '')  AS description,
	ecosystem,
	COALESCE(repo_url, '')     AS repo_url,
	ai_enabled, enabled, created_at, created_via, last_scan_id`

// GetComponent returns the component with the given id, or sql.ErrNoRows.
func (s *Store) GetComponent(ctx context.Context, id int64) (*Component, error) {
	var c Component
	err := s.db.GetContext(ctx, &c,
		`SELECT `+componentColumns+` FROM components WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// GetComponentByName returns the component with the given (project_id, name) tuple.
func (s *Store) GetComponentByName(ctx context.Context, projectID int64, name string) (*Component, error) {
	var c Component
	err := s.db.GetContext(ctx, &c,
		`SELECT `+componentColumns+` FROM components WHERE project_id = ? AND name = ?`,
		projectID, name)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ListComponentsByProject returns all components for a project ordered by created_at DESC.
func (s *Store) ListComponentsByProject(ctx context.Context, projectID int64) ([]*Component, error) {
	rows := []Component{}
	err := s.db.SelectContext(ctx, &rows,
		`SELECT `+componentColumns+` FROM components
		 WHERE project_id = ? ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]*Component, len(rows))
	for i := range rows {
		out[i] = &rows[i]
	}
	return out, nil
}

// CountComponentsByProject returns the number of rows in components for projectID.
func (s *Store) CountComponentsByProject(ctx context.Context, projectID int64) (int, error) {
	var n int
	err := s.db.GetContext(ctx, &n,
		`SELECT COUNT(*) FROM components WHERE project_id = ?`, projectID)
	return n, err
}

// CreateComponent inserts a new component row, enforcing the per-project cap via
// INSERT ... SELECT WHERE (SELECT COUNT(*)...) < cap. Returns the freshly-inserted row.
func (s *Store) CreateComponent(ctx context.Context, projectID int64, name, ecosystem, createdVia string, maxPerProject int) (*Component, error) {
	if maxPerProject <= 0 {
		// No cap — direct insert with ON CONFLICT.
		_, err := s.db.ExecContext(ctx,
			`INSERT INTO components (project_id, name, ecosystem, created_via, enabled, ai_enabled)
			 VALUES (?, ?, ?, ?, TRUE, TRUE)
			 ON CONFLICT (project_id, name) DO NOTHING`,
			projectID, name, ecosystem, createdVia)
		if err != nil {
			return nil, fmt.Errorf("component: insert: %w", err)
		}
		return s.GetComponentByName(ctx, projectID, name)
	}

	// TOCTOU-safe cap check.
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO components (project_id, name, ecosystem, created_via, enabled, ai_enabled)
		 SELECT ?, ?, ?, ?, TRUE, TRUE
		 WHERE (SELECT COUNT(*) FROM components WHERE project_id = ?) < ?
		 ON CONFLICT (project_id, name) DO NOTHING`,
		projectID, name, ecosystem, createdVia, projectID, maxPerProject)
	if err != nil {
		return nil, fmt.Errorf("component: capped insert: %w", err)
	}
	rowsAffected, _ := res.RowsAffected()
	if rowsAffected == 0 {
		// Either ON CONFLICT (component exists) or cap reached. Disambiguate.
		existing, err2 := s.GetComponentByName(ctx, projectID, name)
		if err2 == nil {
			return existing, nil
		}
		return nil, ErrCapReached
	}
	return s.GetComponentByName(ctx, projectID, name)
}

// UpdateComponent applies partial updates to a component row. Nil fields are skipped.
func (s *Store) UpdateComponent(ctx context.Context, id int64, displayName, description, repoURL *string, enabled, aiEnabled *bool) error {
	setClauses := []string{}
	args := []any{}
	if displayName != nil {
		setClauses = append(setClauses, "display_name = ?")
		args = append(args, *displayName)
	}
	if description != nil {
		setClauses = append(setClauses, "description = ?")
		args = append(args, *description)
	}
	if repoURL != nil {
		setClauses = append(setClauses, "repo_url = ?")
		args = append(args, *repoURL)
	}
	if enabled != nil {
		setClauses = append(setClauses, "enabled = ?")
		args = append(args, *enabled)
	}
	if aiEnabled != nil {
		setClauses = append(setClauses, "ai_enabled = ?")
		args = append(args, *aiEnabled)
	}
	if len(setClauses) == 0 {
		return nil
	}
	args = append(args, id)
	q := "UPDATE components SET " + strings.Join(setClauses, ", ") + " WHERE id = ?"
	_, err := s.db.ExecContext(ctx, q, args...)
	return err
}

// DeleteComponent attempts to hard-delete a component row. Returns an error if any
// cve_ignores rows reference it (FK ON DELETE RESTRICT).
func (s *Store) DeleteComponent(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM components WHERE id = ?`, id)
	return err
}

// SetLastScanID advances components.last_scan_id to scanRunID. The pointer only
// moves forward: when a newer run (higher scan_runs.id, i.e. a later SBOM) has
// already published, an older run that finishes later leaves it alone. That
// makes last_scan_id the ordering authority for everything published from a
// run, including the package inventory (see ReplaceComponentPackages).
func (s *Store) SetLastScanID(ctx context.Context, componentID, scanRunID int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE components SET last_scan_id = ?
		  WHERE id = ? AND (last_scan_id IS NULL OR last_scan_id < ?)`,
		scanRunID, componentID, scanRunID)
	return err
}

// scanRunColumns is the canonical SELECT projection for the scan_runs table.
const scanRunColumns = `id, component_id, trigger, status, sbom_blob_path, sbom_size_bytes,
	sbom_format, sbom_sha256, started_at, finished_at,
	COALESCE(scanner_status, '') AS scanner_status,
	critical_count, high_count, medium_count, low_count,
	new_critical_count, new_high_count, component_count,
	COALESCE(error_message, '') AS error_message,
	integrity_violated`

// CreateScanRun inserts a pending scan_run row.
//
// Uses INSERT ... RETURNING id so we don't rely on LastInsertId() — lib/pq
// (Postgres) returns ErrNotSupported from that method, which would 500 the
// upload handler. Modern SQLite (3.35+, the version the embedded driver pins
// to) supports RETURNING natively.
func (s *Store) CreateScanRun(ctx context.Context, componentID int64, trigger, blobPath, sha256, format string, sizeBytes int64) (*ScanRun, error) {
	return s.createScanRun(ctx, componentID, nil, trigger, blobPath, sha256, format, sizeBytes)
}

// CreateReplayScanRun inserts a pending scan_run that replays the SBOM of
// sourceRunID, but only while sourceRunID is still the component's newest
// scan: last_scan_id = sourceRunID and no run of the component is pending,
// running, or done with a higher id (a done run above the pointer; since
// PublishScanRun that only exists from before #423, and Replay heals it with
// HealLastScanID first). Otherwise it returns ErrReplaySuperseded and inserts nothing.
// The check and the insert run under the component row lock that every
// CreateScanRun also takes, so an upload is either visible to the check or
// gets a higher id than the replay (#423).
func (s *Store) CreateReplayScanRun(ctx context.Context, componentID, sourceRunID int64, trigger, blobPath, sha256, format string, sizeBytes int64) (*ScanRun, error) {
	return s.createScanRun(ctx, componentID, &sourceRunID, trigger, blobPath, sha256, format, sizeBytes)
}

// createScanRun inserts a pending scan_run in a transaction that first takes
// the component row lock with a no-op UPDATE (the same idiom as
// applyInventoryChunk). On PostgreSQL the lock serialises run creation per
// component, so run ids are handed out in lock order and a replay's check sees
// every run created before it; on SQLite the write transaction serialises all
// writers anyway. replayOf, when set, makes the insert conditional (see
// CreateReplayScanRun).
func (s *Store) createScanRun(ctx context.Context, componentID int64, replayOf *int64, trigger, blobPath, sha256, format string, sizeBytes int64) (*ScanRun, error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("scan_run: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	lock := `UPDATE components SET last_scan_id = last_scan_id WHERE id = ?`
	args := []any{componentID}
	if replayOf != nil {
		lock += ` AND last_scan_id = ?`
		args = append(args, *replayOf)
	}
	res, err := tx.ExecContext(ctx, lock, args...)
	if err != nil {
		return nil, fmt.Errorf("scan_run: component lock: %w", err)
	}
	if replayOf != nil {
		if n, err := res.RowsAffected(); err != nil {
			return nil, fmt.Errorf("scan_run: component lock: %w", err)
		} else if n == 0 {
			return nil, ErrReplaySuperseded
		}
		var newer int64
		if err := tx.GetContext(ctx, &newer,
			`SELECT COUNT(*) FROM scan_runs
			  WHERE component_id = ?
			    AND (status IN ('pending', 'running') OR (status = 'done' AND id > ?))`,
			componentID, *replayOf); err != nil {
			return nil, fmt.Errorf("scan_run: replay check: %w", err)
		}
		if newer > 0 {
			return nil, ErrReplaySuperseded
		}
	}

	var id int64
	if err := tx.QueryRowxContext(ctx,
		`INSERT INTO scan_runs
		   (component_id, trigger, status, sbom_blob_path, sbom_size_bytes, sbom_format, sbom_sha256, started_at)
		 VALUES (?, ?, 'pending', ?, ?, ?, ?, ?)
		 RETURNING id`,
		componentID, trigger, blobPath, sizeBytes, format, sha256, time.Now().UTC()).Scan(&id); err != nil {
		return nil, fmt.Errorf("scan_run: insert: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("scan_run: commit: %w", err)
	}
	return s.GetScanRun(ctx, id)
}

// GetScanRun returns a scan_run row by id.
func (s *Store) GetScanRun(ctx context.Context, id int64) (*ScanRun, error) {
	var r ScanRun
	err := s.db.GetContext(ctx, &r,
		`SELECT `+scanRunColumns+` FROM scan_runs WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ListScanRunsByComponent returns up to `limit` scan_runs for a component,
// ordered by id DESC so cursor-based pagination is stable. cursor=0 means
// "first page" (no cursor filter); cursor>0 returns rows with id < cursor.
//
// Ordering switches from started_at DESC to id DESC because the keyset cursor
// must be a monotonically-decreasing ordering key, and started_at can have
// ties when a backfill loads multiple runs in the same second.
func (s *Store) ListScanRunsByComponent(ctx context.Context, componentID, cursor int64, limit int) ([]*ScanRun, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows := []ScanRun{}
	if cursor > 0 {
		err := s.db.SelectContext(ctx, &rows,
			`SELECT `+scanRunColumns+` FROM scan_runs
			 WHERE component_id = ? AND id < ?
			 ORDER BY id DESC LIMIT ?`, componentID, cursor, limit)
		if err != nil {
			return nil, err
		}
	} else {
		err := s.db.SelectContext(ctx, &rows,
			`SELECT `+scanRunColumns+` FROM scan_runs
			 WHERE component_id = ?
			 ORDER BY id DESC LIMIT ?`, componentID, limit)
		if err != nil {
			return nil, err
		}
	}
	out := make([]*ScanRun, len(rows))
	for i := range rows {
		out[i] = &rows[i]
	}
	return out, nil
}

// UpdateScanRunStatus updates status, scanner_status JSON, finished_at, error_message,
// and severity counters all in one round-trip.
//
// Only a run still in 'pending' or 'running' can be closed. Without that predicate a
// scan that outlives the stale-run reaper resurrects the row it already marked 'failed':
// the reap has made the component rescan-eligible again, so a second run may already be
// in flight, and both would then call FindPreviousSuccessfulRun against the same
// predecessor and emit scan.new_critical alerts off a wrong new_critical_count. Returns
// ErrScanRunTerminal when the row is already closed, so the caller can decline to
// publish results it can no longer own.
func (s *Store) UpdateScanRunStatus(ctx context.Context, runID int64, status string,
	scannerStatus map[string]string, errorMessage string,
	critical, high, medium, low, newCritical, newHigh, componentCount int64,
) error {
	return updateScanRunStatus(ctx, s.db, runID, status, scannerStatus, errorMessage,
		critical, high, medium, low, newCritical, newHigh, componentCount)
}

// PublishScanRun closes runID as done with its counters and advances the
// component's last_scan_id to it (forward only, as SetLastScanID) in one
// transaction under the component row lock. The two writes used to be
// separate: a failed pointer update, or a crash between them, left a done run
// above last_scan_id, which every later replay saw as a newer scan, so the
// component was never rescanned again (#423). Returns ErrScanRunTerminal,
// writing nothing, when the run already left pending/running.
func (s *Store) PublishScanRun(ctx context.Context, componentID, runID int64,
	scannerStatus map[string]string,
	critical, high, medium, low, newCritical, newHigh, componentCount int64,
) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("scan_runs: begin publish of run %d: %w", runID, err)
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.ExecContext(ctx,
		`UPDATE components SET last_scan_id = last_scan_id WHERE id = ?`, componentID); err != nil {
		return fmt.Errorf("scan_runs: component lock for run %d: %w", runID, err)
	}
	if err := updateScanRunStatus(ctx, tx, runID, StatusDone, scannerStatus, "",
		critical, high, medium, low, newCritical, newHigh, componentCount); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE components SET last_scan_id = ?
		  WHERE id = ? AND (last_scan_id IS NULL OR last_scan_id < ?)`,
		runID, componentID, runID); err != nil {
		return fmt.Errorf("scan_runs: last_scan_id for run %d: %w", runID, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("scan_runs: commit publish of run %d: %w", runID, err)
	}
	return nil
}

// HealLastScanID advances last_scan_id to the component's newest done run
// when it lags behind it, and returns the resulting pointer and whether it
// moved. Since PublishScanRun writes both in one transaction, a done run above
// the pointer only exists from before #423 (a failed or interrupted pointer
// update); without the heal every replay saw that run as a newer scan and
// returned ErrReplaySuperseded forever. One atomic UPDATE, so it is safe
// against concurrent publishes.
func (s *Store) HealLastScanID(ctx context.Context, componentID int64) (pointer *int64, healed bool, err error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE components
		    SET last_scan_id = (SELECT MAX(sr.id) FROM scan_runs sr
		                         WHERE sr.component_id = components.id AND sr.status = 'done')
		  WHERE id = ?
		    AND EXISTS (SELECT 1 FROM scan_runs sr
		                 WHERE sr.component_id = components.id AND sr.status = 'done'
		                   AND (components.last_scan_id IS NULL OR sr.id > components.last_scan_id))`,
		componentID)
	if err != nil {
		return nil, false, fmt.Errorf("components: heal last_scan_id of %d: %w", componentID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, false, fmt.Errorf("components: heal last_scan_id of %d: %w", componentID, err)
	}
	if err := s.db.GetContext(ctx, &pointer, `SELECT last_scan_id FROM components WHERE id = ?`, componentID); err != nil {
		return nil, false, fmt.Errorf("components: read last_scan_id of %d: %w", componentID, err)
	}
	return pointer, n > 0, nil
}

// scanRunExecer is the ExecContext of *config.GateDB and *config.GateTx.
type scanRunExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func updateScanRunStatus(ctx context.Context, db scanRunExecer, runID int64, status string,
	scannerStatus map[string]string, errorMessage string,
	critical, high, medium, low, newCritical, newHigh, componentCount int64,
) error {
	statusJSON, _ := json.Marshal(scannerStatus)
	now := time.Now().UTC()
	var finishedAt sql.NullTime
	if status == StatusDone || status == StatusFailed {
		finishedAt = sql.NullTime{Time: now, Valid: true}
	}
	res, err := db.ExecContext(ctx,
		`UPDATE scan_runs
		   SET status = ?, scanner_status = ?, finished_at = ?,
		       error_message = ?,
		       critical_count = ?, high_count = ?, medium_count = ?, low_count = ?,
		       new_critical_count = ?, new_high_count = ?,
		       component_count = ?
		 WHERE id = ? AND status IN ('pending', 'running')`,
		status, string(statusJSON), finishedAt, errorMessage,
		critical, high, medium, low, newCritical, newHigh, componentCount, runID)
	if err != nil {
		return fmt.Errorf("scan_runs: updating run %d to %s: %w", runID, status, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("scan_runs: rows affected for run %d: %w", runID, err)
	}
	if affected == 0 {
		return fmt.Errorf("scan_runs: run %d not updated to %s: %w", runID, status, ErrScanRunTerminal)
	}
	return nil
}

// FindPreviousSuccessfulRun returns the most recent done scan_run for a component
// with id < runID. Returns sql.ErrNoRows if none exists.
func (s *Store) FindPreviousSuccessfulRun(ctx context.Context, componentID, runID int64) (*ScanRun, error) {
	var r ScanRun
	err := s.db.GetContext(ctx, &r,
		`SELECT `+scanRunColumns+` FROM scan_runs
		 WHERE component_id = ? AND id < ? AND status = 'done'
		 ORDER BY id DESC LIMIT 1`, componentID, runID)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// MarkIntegrityViolated sets integrity_violated=1 on the run.
func (s *Store) MarkIntegrityViolated(ctx context.Context, runID int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE scan_runs SET integrity_violated = TRUE WHERE id = ?`, runID)
	return err
}

// findingColumns is the canonical SELECT projection for scan_findings.
const findingColumns = `id, scan_run_id, component_id, cve_id, package_name, package_version,
	ecosystem, severity,
	COALESCE(cvss_score, 0) AS cvss_score,
	COALESCE(fixed_version, '') AS fixed_version,
	COALESCE(summary, '') AS summary,
	detected_by, is_suppressed, suppressed_by`

// FindingsByRun returns all scan_findings rows for a run.
func (s *Store) FindingsByRun(ctx context.Context, runID int64) ([]*ScanFinding, error) {
	rows := []ScanFinding{}
	err := s.db.SelectContext(ctx, &rows,
		`SELECT `+findingColumns+` FROM scan_findings WHERE scan_run_id = ?`, runID)
	if err != nil {
		return nil, err
	}
	out := make([]*ScanFinding, len(rows))
	for i := range rows {
		out[i] = &rows[i]
	}
	return out, nil
}

// InsertFindings bulk-inserts findings using multi-row VALUES. Default 100 rows/stmt.
func (s *Store) InsertFindings(ctx context.Context, findings []*ScanFinding) error {
	if len(findings) == 0 {
		return nil
	}
	const batchSize = 100
	for start := 0; start < len(findings); start += batchSize {
		end := start + batchSize
		if end > len(findings) {
			end = len(findings)
		}
		batch := findings[start:end]
		placeholders := make([]string, 0, len(batch))
		args := make([]any, 0, len(batch)*12)
		for _, f := range batch {
			placeholders = append(placeholders, "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
			args = append(args,
				f.ScanRunID, f.ComponentID, f.CVEID, f.PackageName, f.PackageVersion,
				f.Ecosystem, f.Severity, f.CVSSScore, f.FixedVersion, f.Summary,
				f.DetectedBy, f.IsSuppressed)
		}
		q := `INSERT INTO scan_findings
			(scan_run_id, component_id, cve_id, package_name, package_version,
			 ecosystem, severity, cvss_score, fixed_version, summary,
			 detected_by, is_suppressed) VALUES ` + strings.Join(placeholders, ",")
		if _, err := s.db.ExecContext(ctx, q, args...); err != nil {
			return fmt.Errorf("scan_findings: bulk insert: %w", err)
		}
	}
	return nil
}

// ignoreColumns is the canonical SELECT projection for cve_ignores.
const ignoreColumns = `id, component_id, cve_id, package_name,
	COALESCE(package_version, '') AS package_version,
	reason, ai_draft_accepted, expires_at, created_against_run_id,
	created_by_email, created_at, revoked_at,
	COALESCE(revoked_by_email, '') AS revoked_by_email`

// CreateIgnore inserts a cve_ignores row. Returns ErrIgnoreExists on unique violation.
// Uses RETURNING id for Postgres compatibility (lib/pq doesn't support
// LastInsertId; modern SQLite ≥3.35 supports RETURNING).
func (s *Store) CreateIgnore(ctx context.Context, ig *Ignore) (*Ignore, error) {
	// expires_at is always persisted in UTC. On SQLite the column is TEXT and every
	// active-ignore comparison binds a UTC "now", so a value kept with the client's
	// offset (RFC3339 "+14:00") would compare lexically wrong and keep suppressing for
	// up to 14 h past real expiry (or expire early for negative offsets).
	var expiresAt *time.Time
	if ig.ExpiresAt != nil {
		utc := ig.ExpiresAt.UTC()
		expiresAt = &utc
	}
	var id int64
	err := s.db.QueryRowxContext(ctx,
		`INSERT INTO cve_ignores
		   (component_id, cve_id, package_name, package_version, reason,
		    ai_draft_accepted, expires_at, created_against_run_id,
		    created_by_email, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 RETURNING id`,
		ig.ComponentID, ig.CVEID, ig.PackageName, nullIfEmpty(ig.PackageVersion), ig.Reason,
		ig.AIDraftAccepted, expiresAt, ig.CreatedAgainstRunID,
		ig.CreatedByEmail, time.Now().UTC()).Scan(&id)
	if err != nil {
		// Unique-violation surface; both backends carry "UNIQUE" / "duplicate" in error text.
		msg := err.Error()
		if strings.Contains(msg, "UNIQUE") || strings.Contains(msg, "duplicate") {
			return nil, ErrIgnoreExists
		}
		return nil, fmt.Errorf("cve_ignores: insert: %w", err)
	}
	return s.GetIgnore(ctx, id)
}

// GetIgnore returns an ignore row by id.
func (s *Store) GetIgnore(ctx context.Context, id int64) (*Ignore, error) {
	var ig Ignore
	err := s.db.GetContext(ctx, &ig,
		`SELECT `+ignoreColumns+` FROM cve_ignores WHERE id = ?`, id)
	if err != nil {
		return nil, err
	}
	return &ig, nil
}

// RevokeIgnore sets revoked_at + revoked_by_email. Idempotent on already-revoked rows.
func (s *Store) RevokeIgnore(ctx context.Context, id int64, byEmail string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE cve_ignores SET revoked_at = ?, revoked_by_email = ?
		 WHERE id = ? AND revoked_at IS NULL`,
		time.Now().UTC(), byEmail, id)
	return err
}

// IgnoreExpirySystemActor is the revoked_by_email recorded when the expiry sweep
// revokes an ignore that crossed its expires_at.
const IgnoreExpirySystemActor = "system:ignore-expiry"

// ActiveIgnorePredicate is the single SQL definition of an active CVE ignore: not
// revoked and not past expires_at. It takes one bind parameter, the current time in
// UTC (expires_at is stored in UTC; on SQLite the comparison is textual). Every query
// that treats an ignore as in force (scan-time suppression, critical notifications,
// ignore lists, project exceptions) MUST use it, so an ignore that crossed expires_at
// stops suppressing new scans and notifications immediately. The suppression already
// stamped on the latest run is cleared by the hourly expiry sweep (ExpireDue). The
// optional prefix is the table alias including the dot ("ci.").
func ActiveIgnorePredicate(prefix string) string {
	return prefix + "revoked_at IS NULL AND (" + prefix + "expires_at IS NULL OR " + prefix + "expires_at > ?)"
}

// ListActiveIgnores returns all active (not revoked, not expired) ignores for a component.
func (s *Store) ListActiveIgnores(ctx context.Context, componentID int64) ([]*Ignore, error) {
	rows := []Ignore{}
	err := s.db.SelectContext(ctx, &rows,
		`SELECT `+ignoreColumns+` FROM cve_ignores
		 WHERE component_id = ? AND `+ActiveIgnorePredicate("")+`
		 ORDER BY created_at DESC`, componentID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	out := make([]*Ignore, len(rows))
	for i := range rows {
		out[i] = &rows[i]
	}
	return out, nil
}

// ListExpiredIgnores returns ignores that are not revoked yet but whose expires_at is
// at or before now — the rows the expiry sweep still has to revoke. The boundary is
// the complement of ActiveIgnorePredicate (expires_at > now).
func (s *Store) ListExpiredIgnores(ctx context.Context, now time.Time) ([]*Ignore, error) {
	rows := []Ignore{}
	err := s.db.SelectContext(ctx, &rows,
		`SELECT `+ignoreColumns+` FROM cve_ignores
		 WHERE revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?`, now.UTC())
	if err != nil {
		return nil, err
	}
	out := make([]*Ignore, len(rows))
	for i := range rows {
		out[i] = &rows[i]
	}
	return out, nil
}

// ExpireIgnore revokes an ignore whose expires_at is at or before now, recording
// IgnoreExpirySystemActor as the revoker. The UPDATE is conditional, so concurrent
// sweeps (several replicas, or Create racing the watcher) revoke a row once: only the
// caller that gets true owns the follow-up (suppression clear, audit row).
func (s *Store) ExpireIgnore(ctx context.Context, id int64, now time.Time) (bool, error) {
	now = now.UTC()
	res, err := s.db.ExecContext(ctx,
		`UPDATE cve_ignores SET revoked_at = ?, revoked_by_email = ?
		 WHERE id = ? AND revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?`,
		now, IgnoreExpirySystemActor, id, now)
	if err != nil {
		return false, fmt.Errorf("cve_ignores: expiring ignore %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("cve_ignores: expiring ignore %d: rows affected: %w", id, err)
	}
	return n > 0, nil
}

// ListRecentRevokedIgnores returns ignores whose revoked_at falls after the
// given cutoff. Surfaces just-expired entries in the UI so users can
// re-create them without typing the reason from scratch.
func (s *Store) ListRecentRevokedIgnores(ctx context.Context, componentID int64, since time.Time) ([]*Ignore, error) {
	rows := []Ignore{}
	err := s.db.SelectContext(ctx, &rows,
		`SELECT `+ignoreColumns+` FROM cve_ignores
		 WHERE component_id = ? AND revoked_at IS NOT NULL AND revoked_at > ?
		 ORDER BY revoked_at DESC LIMIT 100`, componentID, since)
	if err != nil {
		return nil, err
	}
	out := make([]*Ignore, len(rows))
	for i := range rows {
		out[i] = &rows[i]
	}
	return out, nil
}

// IgnoreKey identifies an active ignore for lookup against a scan finding.
// PackageVersion is empty for a per-package ignore and set for a version-pinned one, so
// the two scopes occupy distinct keys.
//
// It is a comparable struct rather than a delimited string on purpose. Package names
// come from operator-uploaded CycloneDX and are not fully trusted: with a "|"-joined key
// a blind ignore on a package literally named `stdlib|1.24.6` would produce the exact
// key a finding for `stdlib` at version `1.24.6` probes first, and would silently
// suppress a different package's finding — dropping it from critical_count and from the
// `shdg --fail-on` gate. A struct key cannot collide.
type IgnoreKey struct {
	CVEID          string
	PackageName    string
	PackageVersion string
}

// FindActiveIgnoresForRun returns active (not revoked, not expired) ignores for the
// component owning runID, keyed by IgnoreKey. Used by scan-time suppression and by the
// critical-notification filter. A version-pinned ignore lands under a key
// carrying its version, so it can only ever match the exact version it was raised against.
func (s *Store) FindActiveIgnoresForRun(ctx context.Context, runID int64) (map[IgnoreKey]int64, error) {
	componentID, err := s.componentIDForRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	rows := []struct {
		ID             int64  `db:"id"`
		CVEID          string `db:"cve_id"`
		PackageName    string `db:"package_name"`
		PackageVersion string `db:"package_version"`
	}{}
	err = s.db.SelectContext(ctx, &rows,
		`SELECT id, cve_id, package_name, COALESCE(package_version, '') AS package_version
		   FROM cve_ignores
		 WHERE component_id = ? AND `+ActiveIgnorePredicate(""), componentID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	m := make(map[IgnoreKey]int64, len(rows))
	for _, r := range rows {
		m[IgnoreKey{CVEID: r.CVEID, PackageName: r.PackageName, PackageVersion: r.PackageVersion}] = r.ID
	}
	return m, nil
}

// ApplySuppression marks every scan_findings row in runID covered by the supplied
// ignore as suppressed. The match scope is decided by the ignore's package_version:
//
//   - empty or NULL — per-package: (component_id, cve_id, package_name), every version.
//     This is the historical behaviour and is preserved byte for byte, so ignores
//     created before version scoping existed keep meaning exactly what they meant.
//   - non-empty — per-version: package_version has to match as well. An ignore raised
//     against a vendored copy of a package then cannot mask the same CVE when it
//     reappears at another version — e.g. suppressing a stdlib CVE that belongs to the
//     bundled trivy binary must not hide the same CVE in our own binary.
//
// GetIgnore projects a NULL package_version to "", so NULL and empty string collapse
// into the same branch here and no SQL NULL comparison is involved. On the findings
// side the comparison stays a plain equality; scan_findings.package_version is NOT
// NULL, so a versionless finding carries "" and a version-pinned ignore does not reach
// it — the fail-closed direction.
func (s *Store) ApplySuppression(ctx context.Context, ignoreID, runID int64) error {
	ignore, err := s.GetIgnore(ctx, ignoreID)
	if err != nil {
		return err
	}
	query := `UPDATE scan_findings
		   SET is_suppressed = TRUE, suppressed_by = ?
		 WHERE scan_run_id = ?
		   AND component_id = ?
		   AND cve_id = ?
		   AND package_name = ?`
	args := []any{ignoreID, runID, ignore.ComponentID, ignore.CVEID, ignore.PackageName}
	if ignore.PackageVersion != "" {
		query += `
		   AND package_version = ?`
		args = append(args, ignore.PackageVersion)
	}
	if _, err := s.db.ExecContext(ctx, query, args...); err != nil {
		return fmt.Errorf("cve_ignores: applying suppression of ignore %d to run %d: %w", ignoreID, runID, err)
	}
	return nil
}

// ClearSuppression undoes ApplySuppression. Idempotent, and scope-agnostic by
// construction: it unwinds exactly the rows this ignore stamped, so it needs no
// knowledge of whether the ignore was per-package or per-version.
func (s *Store) ClearSuppression(ctx context.Context, ignoreID, runID int64) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE scan_findings
		   SET is_suppressed = FALSE, suppressed_by = NULL
		 WHERE scan_run_id = ? AND suppressed_by = ?`,
		runID, ignoreID)
	return err
}

// LatestDoneRunID returns the most recent done run id for a component, or sql.ErrNoRows.
func (s *Store) LatestDoneRunID(ctx context.Context, componentID int64) (int64, error) {
	var id int64
	err := s.db.GetContext(ctx, &id,
		`SELECT id FROM scan_runs
		 WHERE component_id = ? AND status = 'done'
		 ORDER BY id DESC LIMIT 1`, componentID)
	return id, err
}

func (s *Store) componentIDForRun(ctx context.Context, runID int64) (int64, error) {
	var componentID int64
	err := s.db.GetContext(ctx, &componentID,
		`SELECT component_id FROM scan_runs WHERE id = ?`, runID)
	return componentID, err
}

// nullIfEmpty returns sql.NullString.Null=true when s == "".
func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// IsNotFound returns true when err matches sql.ErrNoRows.
func IsNotFound(err error) bool {
	return errors.Is(err, sql.ErrNoRows)
}
