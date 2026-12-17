package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// projectOverrideRequest is the body of POST /api/v1/projects/{id}/overrides.
type projectOverrideRequest struct {
	Ecosystem string `json:"ecosystem"`            // e.g. "npm"
	Name      string `json:"name"`                 // package name as used by the registry
	Version   string `json:"version,omitempty"`    // exact version (required when Scope=="version")
	Scope     string `json:"scope"`                // "package" | "version"
	Kind      string `json:"kind"`                 // "allow" | "deny"
	Reason    string `json:"reason"`               // free-form, mandatory for audit traceability
	ExpiresAt string `json:"expires_at,omitempty"` // RFC3339; empty = no expiry
}

// projectOverrideRevokeRequest is the body of POST /overrides/{overrideId}/revoke.
type projectOverrideRevokeRequest struct {
	Reason string `json:"reason"`
}

// projectOverrideResponse mirrors a single policy_overrides row in the API surface.
type projectOverrideResponse struct {
	ID        int64      `json:"id"`
	ProjectID int64      `json:"project_id"`
	Ecosystem string     `json:"ecosystem"`
	Name      string     `json:"name"`
	Version   string     `json:"version,omitempty"`
	Scope     string     `json:"scope"`
	Kind      string     `json:"kind"`
	Reason    string     `json:"reason"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Revoked   bool       `json:"revoked"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	// Components of this project whose latest SBOM lists the overridden
	// package (informational; empty without a vulnerability scan).
	Components []component.ComponentRef `json:"components"`
}

// AutoAddedOverrideReasonMarker is the suffix migration 041 appends to the
// reason of every override it copied into a project (global rows and other
// projects' allow rows). `?auto_added=true` on the project override list
// selects rows carrying it so owners can bulk-review and revoke unused copies.
const AutoAddedOverrideReasonMarker = " (auto-added to this project by migration 041)"

// handleListProjectOverrides returns active + revoked overrides for a project.
//
// GET /api/v1/projects/{id}/overrides[?auto_added=true]
//
// Used by the Project Detail UI to surface per-project allow/deny rows
// (especially license-flavoured ones backfilled by migration 036). Includes
// revoked rows so operators can see history; the UI filters by `revoked` for
// the "active" panel.
func (s *Server) handleListProjectOverrides(w http.ResponseWriter, r *http.Request) {
	projectID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid project id")
		return
	}
	// Confirm project exists so the response distinguishes "no overrides" from
	// "no such project".
	if _, err := s.projectSvc.GetByID(projectID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		log.Error().Err(err).Int64("project_id", projectID).Msg("api: project lookup failed")
		writeError(w, http.StatusInternalServerError, "project lookup failed")
		return
	}

	autoAdded := false
	if v := r.URL.Query().Get("auto_added"); v != "" {
		parsed, perr := strconv.ParseBool(v)
		if perr != nil {
			writeError(w, http.StatusBadRequest, "invalid auto_added value: expected a boolean")
			return
		}
		autoAdded = parsed
	}

	out, err := s.queryProjectOverrides(r.Context(), projectID, autoAdded, false)
	if err != nil {
		log.Error().Err(err).Int64("project_id", projectID).Msg("api: list project overrides failed")
		writeError(w, http.StatusInternalServerError, "failed to list overrides")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// queryProjectOverrides loads a project's overrides, newest first, with the
// components that pull each package in (one batch lookup). autoAdded keeps
// only migration 041 copies; activeOnly drops revoked rows.
func (s *Server) queryProjectOverrides(ctx context.Context, projectID int64, autoAdded, activeOnly bool) ([]projectOverrideResponse, error) {
	query := `SELECT id, project_id, ecosystem, name, version, scope, kind, reason,
		        created_by, created_at, expires_at, revoked, revoked_at
		   FROM policy_overrides
		  WHERE project_id = ?`
	args := []any{projectID}
	if autoAdded {
		query += ` AND reason LIKE ? ESCAPE '\'`
		args = append(args, "%"+escapeLike(AutoAddedOverrideReasonMarker))
	}
	if activeOnly {
		query += ` AND revoked = FALSE`
	}
	rows, err := s.db.QueryxContext(ctx, query+` ORDER BY created_at DESC, id DESC`, args...)
	if err != nil {
		return nil, fmt.Errorf("listing project overrides: %w", err)
	}
	defer rows.Close() //nolint:errcheck

	out := []projectOverrideResponse{}
	for rows.Next() {
		var (
			po         projectOverrideResponse
			version    sql.NullString
			expiresAt  sql.NullTime
			revokedAt  sql.NullTime
			projectIDc sql.NullInt64
		)
		if err := rows.Scan(
			&po.ID, &projectIDc, &po.Ecosystem, &po.Name, &version, &po.Scope, &po.Kind, &po.Reason,
			&po.CreatedBy, &po.CreatedAt, &expiresAt, &po.Revoked, &revokedAt,
		); err != nil {
			return nil, fmt.Errorf("scanning project override: %w", err)
		}
		if projectIDc.Valid {
			po.ProjectID = projectIDc.Int64
		}
		if version.Valid {
			po.Version = version.String
		}
		if expiresAt.Valid {
			t := expiresAt.Time
			po.ExpiresAt = &t
		}
		if revokedAt.Valid {
			t := revokedAt.Time
			po.RevokedAt = &t
		}
		out = append(out, po)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating project overrides: %w", err)
	}

	targets := make([]overrideTarget, len(out))
	for i := range out {
		pid := out[i].ProjectID
		targets[i] = overrideTarget{ProjectID: &pid, Ecosystem: out[i].Ecosystem, Name: out[i].Name, Version: out[i].Version, Scope: out[i].Scope}
	}
	for i, comps := range s.componentsForOverrides(ctx, targets) {
		out[i].Components = comps
	}
	return out, nil
}

// handleCreateProjectOverride writes a new per-project policy override.
//
// POST /api/v1/projects/{id}/overrides
//
// Whitelist (kind=allow) lets the package through despite a license/scan
// block; blacklist (kind=deny) blocks it even when policy would allow it.
// scope="package" applies to every version, scope="version" to the exact
// version field. Returns 409 if an active override of the same (eco, name,
// version, scope, kind) already exists for this project.
func (s *Server) handleCreateProjectOverride(w http.ResponseWriter, r *http.Request) {
	projectID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid project id")
		return
	}

	// Confirm project exists — avoid leaving FK-orphaned overrides behind if
	// the URL id is bogus — and is enabled (#417).
	proj, err := s.projectSvc.GetByID(projectID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		log.Error().Err(err).Int64("project_id", projectID).Msg("api: project lookup failed")
		writeError(w, http.StatusInternalServerError, "project lookup failed")
		return
	}
	if !proj.Enabled {
		writeError(w, http.StatusConflict, errProjectDisabledMsg)
		return
	}

	var req projectOverrideRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Ecosystem == "" || req.Name == "" {
		writeError(w, http.StatusBadRequest, "ecosystem and name are required")
		return
	}
	eco, err := scanner.CanonicalEcosystem(req.Ecosystem)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Ecosystem = string(eco)
	// Canonical name (NuGet lowercase, PyPI PEP 503) — the form policy
	// lookups compare against.
	if err := scanner.ValidatePackageName(scanner.Ecosystem(req.Ecosystem), req.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Name = scanner.CanonicalPackageName(scanner.Ecosystem(req.Ecosystem), req.Name)
	// NuGet versions are case-insensitive: store the canonical form (#406).
	req.Version = scanner.CanonicalVersion(scanner.Ecosystem(req.Ecosystem), req.Version)
	switch req.Scope {
	case "package":
		req.Version = "" // package-scope ignores version
	case "version":
		if req.Version == "" {
			writeError(w, http.StatusBadRequest, "version is required when scope=version")
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "scope must be 'package' or 'version'")
		return
	}
	if req.Kind != "allow" && req.Kind != "deny" {
		writeError(w, http.StatusBadRequest, "kind must be 'allow' or 'deny'")
		return
	}
	if req.Reason == "" {
		writeError(w, http.StatusBadRequest, "reason is required for audit traceability")
		return
	}
	var expiresAt *time.Time
	if req.ExpiresAt != "" {
		t, err := time.Parse(time.RFC3339, req.ExpiresAt)
		if err != nil {
			writeError(w, http.StatusBadRequest, "expires_at must be RFC3339")
			return
		}
		t = t.UTC()
		expiresAt = &t
	}

	now := time.Now().UTC()
	if expiresAt != nil && !expiresAt.After(now) {
		// An override that is already expired never applies.
		writeError(w, http.StatusBadRequest, "expires_at must be in the future")
		return
	}
	userEmail := userEmailFromRequest(r)

	// RETURNING id, not LastInsertId: lib/pq does not support LastInsertId
	// (the id would silently be 0 on PostgreSQL). SQLite 3.35+ supports
	// RETURNING natively.
	tx, err := beginOverrideWriteTx(r.Context(), s.db)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin transaction")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	// An expired, never revoked row on the same key still holds the unique
	// active slot; revoke it first (#422).
	if err := revokeExpiredOverrideSlot(r.Context(), tx, projectOverrideRow{
		ProjectID: projectID, Ecosystem: req.Ecosystem, Name: req.Name, Version: req.Version,
		Scope: req.Scope, Kind: req.Kind,
	}, userEmail, now); err != nil {
		log.Error().Err(err).Int64("project_id", projectID).Msg("api: revoking expired project override failed")
		writeError(w, http.StatusInternalServerError, "failed to create override")
		return
	}

	var overrideID int64
	err = tx.QueryRowxContext(r.Context(),
		`INSERT INTO policy_overrides
		   (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, expires_at, revoked)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, FALSE)
		 RETURNING id`,
		req.Ecosystem, req.Name, req.Version, req.Scope, projectID, req.Kind, req.Reason, userEmail, now, expiresAt).Scan(&overrideID)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		_ = tx.Rollback()
		// SQLite unique-constraint message and Postgres "duplicate key" both
		// surface as a generic error here. Try a duplicate lookup so the
		// caller gets a meaningful 409 response.
		if isDuplicateOverride(s, r, projectID, req) {
			writeError(w, http.StatusConflict, "an active override of the same (package, version, scope, kind) already exists for this project")
			return
		}
		log.Error().Err(err).Int64("project_id", projectID).Msg("api: insert project override failed")
		writeError(w, http.StatusInternalServerError, "failed to create override")
		return
	}

	_ = adapter.WriteAuditLog(s.db, model.AuditEntry{
		EventType:    model.EventOverrideCreated,
		ProjectID:    &projectID,
		Reason:       fmt.Sprintf("project override #%d created (kind=%s scope=%s %s:%s%s%s)", overrideID, req.Kind, req.Scope, req.Ecosystem, req.Name, ifNotEmpty(":", req.Version), ifNotEmpty(" reason=", req.Reason)),
		UserEmail:    userEmail,
		MetadataJSON: fmt.Sprintf(`{"override_id":%d,"kind":%q,"scope":%q,"ecosystem":%q,"name":%q,"version":%q}`, overrideID, req.Kind, req.Scope, req.Ecosystem, req.Name, req.Version),
	})

	writeJSON(w, http.StatusCreated, projectOverrideResponse{
		ID:        overrideID,
		ProjectID: projectID,
		Ecosystem: req.Ecosystem,
		Name:      req.Name,
		Version:   req.Version,
		Scope:     req.Scope,
		Kind:      req.Kind,
		Reason:    req.Reason,
		CreatedBy: userEmail,
		CreatedAt: now,
		ExpiresAt: expiresAt,
	})
}

// handleRevokeProjectOverride sets revoked=true on a project's override.
//
// POST /api/v1/projects/{id}/overrides/{overrideId}/revoke
//
// Idempotent — revoking an already-revoked override is a no-op (200 OK).
// Returns 404 if the override doesn't exist or doesn't belong to this project.
func (s *Server) handleRevokeProjectOverride(w http.ResponseWriter, r *http.Request) {
	projectID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid project id")
		return
	}
	overrideID, err := strconv.ParseInt(chi.URLParam(r, "overrideId"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid override id")
		return
	}

	var req projectOverrideRevokeRequest
	_ = json.NewDecoder(r.Body).Decode(&req) // body is optional

	now := time.Now().UTC()
	userEmail := userEmailFromRequest(r)

	res, err := s.db.ExecContext(r.Context(),
		`UPDATE policy_overrides
		    SET revoked = TRUE, revoked_at = ?
		  WHERE id = ? AND project_id = ? AND revoked = FALSE`,
		now, overrideID, projectID)
	if err != nil {
		log.Error().Err(err).Int64("override_id", overrideID).Msg("api: revoke override failed")
		writeError(w, http.StatusInternalServerError, "failed to revoke override")
		return
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		// Distinguish "doesn't belong here / not found" from "already revoked".
		var ownerProject sql.NullInt64
		var alreadyRevoked sql.NullBool
		err = s.db.QueryRowContext(r.Context(),
			`SELECT project_id, revoked FROM policy_overrides WHERE id = ?`, overrideID).
			Scan(&ownerProject, &alreadyRevoked)
		if errors.Is(err, sql.ErrNoRows) || !ownerProject.Valid || ownerProject.Int64 != projectID {
			writeError(w, http.StatusNotFound, "override not found in this project")
			return
		}
		// Already revoked — return success silently (idempotent).
		writeJSON(w, http.StatusOK, map[string]any{"id": overrideID, "revoked": true, "already_revoked": true})
		return
	}

	_ = adapter.WriteAuditLog(s.db, model.AuditEntry{
		EventType:    model.EventOverrideRevoked,
		ProjectID:    &projectID,
		Reason:       fmt.Sprintf("project override #%d revoked%s", overrideID, ifNotEmpty(": ", req.Reason)),
		UserEmail:    userEmail,
		MetadataJSON: fmt.Sprintf(`{"override_id":%d,"revoke_reason":%q}`, overrideID, req.Reason),
	})

	writeJSON(w, http.StatusOK, map[string]any{"id": overrideID, "revoked": true})
}

// isDuplicateOverride reports whether an active override matching req already
// exists for the project, so the create handler can map a unique-constraint
// failure to a 409. req.Name is canonical; the stored name is compared via
// policy.OverrideNameColumn so a legacy mixed-case NuGet row also counts.
func isDuplicateOverride(s *Server, r *http.Request, projectID int64, req projectOverrideRequest) bool {
	var n int
	err := s.db.QueryRowContext(r.Context(),
		`SELECT COUNT(*) FROM policy_overrides
		  WHERE project_id = ? AND ecosystem = ? AND `+policy.OverrideNameColumn(scanner.Ecosystem(req.Ecosystem))+` = ? AND `+policy.OverrideVersionColumn(scanner.Ecosystem(req.Ecosystem))+` = ?
		    AND scope = ? AND kind = ? AND revoked = FALSE`,
		projectID, req.Ecosystem, req.Name, req.Version, req.Scope, req.Kind).Scan(&n)
	return err == nil && n > 0
}

// ifNotEmpty returns prefix+s when s is non-empty, otherwise "". Used to
// keep audit reason strings tidy without conditional branches.
func ifNotEmpty(prefix, s string) string {
	if s == "" {
		return ""
	}
	return prefix + s
}
