package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

type createOverrideRequest struct {
	ProjectID int64  `json:"project_id"`
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Scope     string `json:"scope"`
	Kind      string `json:"kind"` // "allow" (default) | "deny"
	Reason    string `json:"reason"`
}

func (req createOverrideRequest) validate() error {
	if req.ProjectID <= 0 {
		return errProjectRequired
	}
	if req.Ecosystem == "" || req.Name == "" {
		return fmt.Errorf("ecosystem and name are required")
	}
	if req.Kind != "allow" && req.Kind != "deny" {
		return fmt.Errorf("kind must be 'allow' or 'deny'")
	}
	if req.Scope != "version" && req.Scope != "package" {
		return fmt.Errorf("scope must be 'version' or 'package'")
	}
	if req.Scope == "version" && req.Version == "" {
		return fmt.Errorf("version is required when scope is 'version'")
	}
	return nil
}

// overrideListRow is one row of GET /api/v1/overrides: the override plus the
// label of its project ("" for a legacy global row).
type overrideListRow struct {
	model.PolicyOverride
	ProjectLabel string `db:"project_label" json:"project_label"`
	// Components of the owning project whose latest SBOM lists the
	// overridden package (informational; empty without a vulnerability scan).
	Components []component.ComponentRef `db:"-" json:"components"`
}

// handleListOverrides handles GET /api/v1/overrides.
//
// Filters: active=true, ecosystem, name (substring), project_id, project
// (exact project label). Each row carries project_label. The projects join is
// on the primary key, so it never multiplies rows.
func (s *Server) handleListOverrides(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r.URL.Query())
	offset := (page - 1) * perPage
	activeOnly := r.URL.Query().Get("active") == "true"
	ecosystemFilter := r.URL.Query().Get("ecosystem")
	nameFilter := r.URL.Query().Get("name")
	projectFilter := r.URL.Query().Get("project_id")
	projectLabelFilter := r.URL.Query().Get("project")

	// Build WHERE clauses
	var conditions []string
	var countArgs []any
	if activeOnly {
		conditions = append(conditions, `po.revoked = FALSE`)
	}
	if ecosystemFilter != "" {
		conditions = append(conditions, `po.ecosystem = ?`)
		countArgs = append(countArgs, ecosystemFilter)
	}
	if nameFilter != "" {
		conditions = append(conditions, `po.name LIKE ? ESCAPE '\'`)
		countArgs = append(countArgs, "%"+escapeLike(nameFilter)+"%")
	}
	if projectFilter != "" {
		pid, err := strconv.ParseInt(projectFilter, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid project_id")
			return
		}
		conditions = append(conditions, `po.project_id = ?`)
		countArgs = append(countArgs, pid)
	}
	if projectLabelFilter != "" {
		conditions = append(conditions, `p.label = ?`)
		countArgs = append(countArgs, projectLabelFilter)
	}

	where := ""
	if len(conditions) > 0 {
		where = ` WHERE ` + strings.Join(conditions, ` AND `)
	}
	from := ` FROM policy_overrides po LEFT JOIN projects p ON p.id = po.project_id`

	var total int
	countQuery := `SELECT COUNT(*)` + from + where
	if err := s.db.QueryRowContext(r.Context(), countQuery, countArgs...).Scan(&total); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to count overrides")
		return
	}

	query := `SELECT po.id, po.project_id, po.kind, po.ecosystem, po.name, po.version, po.scope, po.reason,
	                 po.created_by, po.created_at, po.expires_at, po.revoked, po.revoked_at,
	                 COALESCE(p.label, '') AS project_label` + from + where +
		` ORDER BY po.ecosystem ASC, po.name ASC, project_label ASC, po.id ASC LIMIT ? OFFSET ?`
	args := append(countArgs, perPage, offset)

	rows, err := s.db.QueryxContext(r.Context(), query, args...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to query overrides")
		return
	}
	defer rows.Close()

	// No capacity hint from perPage: append grows to at most maxPerPage rows.
	items := []overrideListRow{}
	for rows.Next() {
		var row overrideListRow
		if err := rows.StructScan(&row); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to scan override row")
			return
		}
		items = append(items, row)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "error iterating override rows")
		return
	}

	targets := make([]overrideTarget, len(items))
	for i := range items {
		o := items[i].PolicyOverride
		targets[i] = overrideTarget{ProjectID: o.ProjectID, Ecosystem: o.Ecosystem, Name: o.Name, Version: o.Version, Scope: string(o.Scope)}
	}
	for i, comps := range s.componentsForOverrides(r.Context(), targets) {
		items[i].Components = comps
	}

	writeJSON(w, http.StatusOK, paginatedResponse{
		Data:    items,
		Page:    page,
		PerPage: perPage,
		Total:   total,
	})
}

// overrideAuthor returns the e-mail of the signed-in user, or "api" for a
// request without a user (auth disabled, or a token without an e-mail).
func overrideAuthor(r *http.Request) string {
	if email := userEmailFromRequest(r); email != "" {
		return email
	}
	return "api"
}

// maxOverrideBodyBytes caps the JSON body of the override endpoints. A real
// body is well under 1 KiB; the cap keeps a huge reason string from being
// read into memory.
const maxOverrideBodyBytes = 64 << 10

// writeOverrideBodyError answers a body decode error: 413 when the body is
// over maxOverrideBodyBytes, 400 otherwise.
func writeOverrideBodyError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	writeError(w, http.StatusBadRequest, "invalid JSON body")
}

// handleCreateOverride handles POST /api/v1/overrides. The body must name a
// project (ADR-023). The override applies only to that project and does not
// change the shared artifact_status.
func (s *Server) handleCreateOverride(w http.ResponseWriter, r *http.Request) {
	var req createOverrideRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxOverrideBodyBytes)).Decode(&req); err != nil {
		writeOverrideBodyError(w, err)
		return
	}
	if req.Kind == "" {
		req.Kind = "allow"
	}
	if err := req.validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	eco, err := scanner.CanonicalEcosystem(req.Ecosystem)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Ecosystem = string(eco)
	if !s.requireProject(w, r, req.ProjectID) {
		return
	}

	// Canonicalize the package name so admins can type either spelling
	// (e.g. PyPI's `strawberry-graphql` vs `strawberry_graphql`) and the
	// inserted row matches the artifact's stored canonical name.
	if err := scanner.ValidatePackageName(scanner.Ecosystem(req.Ecosystem), req.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Name = scanner.CanonicalPackageName(scanner.Ecosystem(req.Ecosystem), req.Name)
	// NuGet versions are case-insensitive: store the canonical form (#406).
	req.Version = scanner.CanonicalVersion(scanner.Ecosystem(req.Ecosystem), req.Version)

	// If scope is package, clear version
	version := req.Version
	if req.Scope == "package" {
		version = ""
	}

	now := time.Now().UTC()
	userEmail := userEmailFromRequest(r)

	tx, err := beginOverrideWriteTx(r.Context(), s.db)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin transaction")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	ov, err := upsertProjectOverride(r.Context(), tx, projectOverrideRow{
		ProjectID: req.ProjectID, Ecosystem: req.Ecosystem, Name: req.Name, Version: version,
		Scope: req.Scope, Kind: req.Kind, Reason: req.Reason, CreatedBy: overrideAuthor(r), CreatedAt: now,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to resolve override")
		return
	}

	// An existing override is returned unchanged: no audit row, no alert.
	artifactID := fmt.Sprintf("%s:%s:%s", req.Ecosystem, scanner.ArtifactIDNameSegment(scanner.Ecosystem(req.Ecosystem), req.Name), req.Version)
	if ov.Created {
		_, err = tx.ExecContext(r.Context(),
			`INSERT INTO audit_log (ts, event_type, artifact_id, project_id, reason, user_email)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			now, model.EventOverrideCreated, artifactID, req.ProjectID, req.Reason, userEmail)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to write audit log")
			return
		}
	}

	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to commit transaction")
		return
	}
	if ov.Created {
		projectID := req.ProjectID
		adapter.DispatchAlert(model.AuditEntry{
			EventType:  model.EventOverrideCreated,
			ArtifactID: artifactID,
			ProjectID:  &projectID,
			Reason:     req.Reason,
			UserEmail:  userEmail,
		})
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         ov.ID,
		"created":    ov.Created,
		"project_id": req.ProjectID,
		"ecosystem":  req.Ecosystem,
		"name":       req.Name,
		"version":    version,
		"scope":      req.Scope,
		"kind":       req.Kind,
		"reason":     ov.Reason,
	})
}

// handleRevokeOverride handles DELETE /api/v1/overrides/{id}.
func (s *Server) handleRevokeOverride(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid override ID")
		return
	}

	now := time.Now().UTC()

	// Read-then-write: take the write lock first (SQLITE_BUSY_SNAPSHOT).
	tx, err := beginOverrideWriteTx(r.Context(), s.db)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin transaction")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	// Get override details for audit log
	var override model.PolicyOverride
	err = tx.QueryRowxContext(r.Context(),
		`SELECT id, project_id, ecosystem, name, version, scope, reason, created_by, created_at, revoked
		 FROM policy_overrides WHERE id = ?`, id).StructScan(&override)
	if err != nil {
		writeError(w, http.StatusNotFound, "override not found")
		return
	}
	if override.Revoked {
		writeError(w, http.StatusConflict, "override is already revoked")
		return
	}

	_, err = tx.ExecContext(r.Context(),
		`UPDATE policy_overrides SET revoked = TRUE, revoked_at = ? WHERE id = ?`,
		now, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke override")
		return
	}

	artifactID := fmt.Sprintf("%s:%s:%s", override.Ecosystem, scanner.ArtifactIDNameSegment(scanner.Ecosystem(override.Ecosystem), override.Name), override.Version)
	userEmail := userEmailFromRequest(r)
	_, err = tx.ExecContext(r.Context(),
		`INSERT INTO audit_log (ts, event_type, artifact_id, project_id, reason, user_email)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		now, model.EventOverrideRevoked, artifactID, override.ProjectID, fmt.Sprintf("revoked override #%d", id), userEmail)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to write audit log")
		return
	}

	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to commit transaction")
		return
	}
	adapter.DispatchAlert(model.AuditEntry{
		EventType:  model.EventOverrideRevoked,
		ArtifactID: artifactID,
		ProjectID:  override.ProjectID,
		Reason:     fmt.Sprintf("revoked override #%d", id),
		UserEmail:  userEmail,
	})

	writeJSON(w, http.StatusOK, map[string]string{
		"status": "revoked",
		"id":     idStr,
	})
}

// handleCreateArtifactOverride handles POST /api/v1/artifacts/{id}/override.
// This is a convenience endpoint that creates a project ALLOW override from an
// artifact ID. The body must name a project (ADR-023). The shared
// artifact_status does not change.
func (s *Server) handleCreateArtifactOverride(w http.ResponseWriter, r *http.Request) {
	id := artifactID(r)

	// Validate the ID shape; ecosystem/name/version come from the artifact row
	// below, not from splitting the ID: a Maven name is "group:artifact" and a
	// per-file ID carries a filename after the version (#411).
	if strings.Count(id, ":") < 2 {
		writeError(w, http.StatusBadRequest, "invalid artifact ID format, expected ecosystem:name:version[:...]")
		return
	}

	var body struct {
		ProjectID int64  `json:"project_id"`
		Reason    string `json:"reason"`
		Scope     string `json:"scope"`
	}
	body.Scope = "version" // default
	body.Reason = "false positive"
	// Decode whenever there is a body (a chunked request has ContentLength
	// -1); an empty body is io.EOF and keeps the defaults.
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxOverrideBodyBytes)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeOverrideBodyError(w, err)
			return
		}
	}
	if body.ProjectID <= 0 {
		writeError(w, http.StatusBadRequest, errProjectRequired.Error())
		return
	}
	if body.Scope != "version" && body.Scope != "package" {
		body.Scope = "version"
	}

	// Check artifact exists and read the coordinates the override applies to.
	var artEco, artName, artVersion string
	err := s.db.QueryRowContext(r.Context(), `SELECT ecosystem, name, version FROM artifacts WHERE id = ?`, id).
		Scan(&artEco, &artName, &artVersion)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check artifact")
		return
	}
	if refuseLegacyDockerOverride(w, artEco, artName) {
		return
	}
	if !s.requireProject(w, r, body.ProjectID) {
		return
	}

	version := artVersion
	if body.Scope == "package" {
		version = ""
	}

	now := time.Now().UTC()
	userEmail := userEmailFromRequest(r)

	tx, err := beginOverrideWriteTx(r.Context(), s.db)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin transaction")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	ov, err := upsertProjectOverride(r.Context(), tx, projectOverrideRow{
		ProjectID: body.ProjectID, Ecosystem: artEco, Name: artName, Version: version,
		Scope: body.Scope, Kind: "allow", Reason: body.Reason, CreatedBy: overrideAuthor(r), CreatedAt: now,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to resolve override")
		return
	}

	// An existing override is returned unchanged: no audit row, no alert.
	if ov.Created {
		_, err = tx.ExecContext(r.Context(),
			`INSERT INTO audit_log (ts, event_type, artifact_id, project_id, reason, user_email)
			 VALUES (?, ?, ?, ?, ?, ?)`,
			now, model.EventOverrideCreated, id, body.ProjectID, body.Reason, userEmail)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to write audit log")
			return
		}
	}

	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to commit transaction")
		return
	}
	if ov.Created {
		projectID := body.ProjectID
		adapter.DispatchAlert(model.AuditEntry{
			EventType:  model.EventOverrideCreated,
			ArtifactID: id,
			ProjectID:  &projectID,
			Reason:     body.Reason,
			UserEmail:  userEmail,
		})
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"id":          ov.ID,
		"created":     ov.Created,
		"artifact_id": id,
		"project_id":  body.ProjectID,
		"scope":       body.Scope,
		"reason":      ov.Reason,
	})
}

// errProjectRequired is returned when an override request names no project.
var errProjectRequired = errors.New("project_id is required: overrides are per project")

// errProjectDisabledMsg is the 409 body for an override write on a disabled
// project (#417).
const errProjectDisabledMsg = "project is disabled: overrides cannot be created for it; re-enable the project first"

// requireProject writes 404 and returns false when the project does not
// exist, and 409 when it is disabled (#417): a disabled project's proxy
// requests are refused, so an override for it would never apply.
func (s *Server) requireProject(w http.ResponseWriter, r *http.Request, projectID int64) bool {
	var enabled bool
	err := s.db.QueryRowContext(r.Context(), `SELECT enabled FROM projects WHERE id = ?`, projectID).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "project not found")
		return false
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "project lookup failed")
		return false
	}
	if !enabled {
		writeError(w, http.StatusConflict, errProjectDisabledMsg)
		return false
	}
	return true
}

// beginOverrideWriteTx starts a transaction for an override write and takes
// the database write lock up front. On SQLite (WAL) a deferred transaction
// that reads before it writes fails with SQLITE_BUSY_SNAPSHOT when another
// writer commits in between; a write as the first statement makes SQLite
// wait for the lock (busy_timeout) instead. The statement matches no row, so
// on PostgreSQL it is a no-op and takes no row lock.
func beginOverrideWriteTx(ctx context.Context, db *config.GateDB) (*config.GateTx, error) {
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE policy_overrides SET revoked = revoked WHERE id = -1`); err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("taking override write lock: %w", err)
	}
	return tx, nil
}

// revokeExpiredOverrideSlot revokes the active overrides on o's unique-index
// key whose expires_at has passed (#422). Such a row no longer applies but
// still holds idx_policy_overrides_unique_active, so a new override for the
// same key would hit a duplicate (409) or be silently folded into the
// expired row. Each revocation writes an OVERRIDE_REVOKED audit row in the
// caller's transaction. o.Name and o.Version must be canonical.
func revokeExpiredOverrideSlot(ctx context.Context, tx *config.GateTx, o projectOverrideRow, actor string, now time.Time) error {
	eco := scanner.Ecosystem(o.Ecosystem)
	var rows []struct {
		ID        int64     `db:"id"`
		ExpiresAt time.Time `db:"expires_at"`
	}
	if err := tx.SelectContext(ctx, &rows,
		`SELECT id, expires_at FROM policy_overrides
		  WHERE COALESCE(project_id, 0) = ? AND ecosystem = ? AND `+policy.OverrideNameColumn(eco)+` = ?
		    AND `+policy.OverrideVersionColumn(eco)+` = ? AND scope = ? AND kind = ?
		    AND revoked = FALSE AND expires_at IS NOT NULL`,
		o.ProjectID, o.Ecosystem, o.Name, o.Version, o.Scope, o.Kind); err != nil {
		return fmt.Errorf("listing expired overrides: %w", err)
	}
	for _, row := range rows {
		// Compared in Go against the same `now` the caller stamps on the
		// new row, independent of how the driver stores timestamps.
		if row.ExpiresAt.After(now) {
			continue
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE policy_overrides SET revoked = TRUE, revoked_at = ? WHERE id = ? AND revoked = FALSE`, now, row.ID)
		if err != nil {
			return fmt.Errorf("revoking expired override %d: %w", row.ID, err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		var projectID *int64
		if o.ProjectID > 0 {
			pid := o.ProjectID
			projectID = &pid
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO audit_log (ts, event_type, artifact_id, project_id, reason, metadata_json, user_email)
			 VALUES (?, ?, '', ?, ?, ?, ?)`,
			now, model.EventOverrideRevoked, projectID,
			fmt.Sprintf("expired override #%d revoked to make room for a new override on the same key", row.ID),
			fmt.Sprintf(`{"override_id":%d,"expired_at":%q,"cause":"expired"}`, row.ID, row.ExpiresAt.UTC().Format(time.RFC3339)),
			actor); err != nil {
			return fmt.Errorf("auditing expired override %d: %w", row.ID, err)
		}
	}
	return nil
}

// projectOverrideRow holds the columns of one policy_overrides insert.
type projectOverrideRow struct {
	ProjectID int64
	Ecosystem string
	Name      string
	Version   string
	Scope     string
	Kind      string
	Reason    string
	CreatedBy string
	CreatedAt time.Time
}

// upsertedOverride is the result of upsertProjectOverride.
type upsertedOverride struct {
	ID int64
	// Created is false when an active, unexpired row with the same key
	// already existed and was returned unchanged.
	Created bool
	// Reason is the stored reason: the request's on a new row, the existing
	// row's otherwise.
	Reason string
}

// upsertProjectOverride inserts a project override, or returns the active,
// unexpired row with the same key unchanged (the unique-active index prevents
// duplicates; an expired row is revoked first).
func upsertProjectOverride(ctx context.Context, tx *config.GateTx, o projectOverrideRow) (upsertedOverride, error) {
	// Store the canonical name so policy lookups (which normalise the request
	// name the same way) match regardless of the source spelling.
	o.Name = scanner.CanonicalPackageName(scanner.Ecosystem(o.Ecosystem), o.Name)
	o.Version = scanner.CanonicalVersion(scanner.Ecosystem(o.Ecosystem), o.Version)
	// An expired row on the same key must not be reused (#422).
	if err := revokeExpiredOverrideSlot(ctx, tx, o, o.CreatedBy, o.CreatedAt); err != nil {
		return upsertedOverride{}, err
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO policy_overrides (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, revoked)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, FALSE)
		 ON CONFLICT DO NOTHING`,
		o.Ecosystem, o.Name, o.Version, o.Scope, o.ProjectID, o.Kind, o.Reason, o.CreatedBy, o.CreatedAt)
	if err != nil {
		return upsertedOverride{}, fmt.Errorf("inserting project override: %w", err)
	}
	inserted, err := res.RowsAffected()
	if err != nil {
		return upsertedOverride{}, fmt.Errorf("inserting project override: %w", err)
	}
	out := upsertedOverride{Created: inserted > 0}
	if err := tx.QueryRowxContext(ctx,
		`SELECT id, reason FROM policy_overrides
		 WHERE project_id = ? AND ecosystem = ? AND `+policy.OverrideNameColumn(scanner.Ecosystem(o.Ecosystem))+` = ?
		   AND `+policy.OverrideVersionColumn(scanner.Ecosystem(o.Ecosystem))+` = ? AND scope = ? AND kind = ? AND revoked = FALSE`,
		o.ProjectID, o.Ecosystem, o.Name, o.Version, o.Scope, o.Kind).Scan(&out.ID, &out.Reason); err != nil {
		return upsertedOverride{}, fmt.Errorf("resolving project override: %w", err)
	}
	return out, nil
}
