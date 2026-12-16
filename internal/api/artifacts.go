package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/auth"
	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// artifactDBRow is used for scanning DB rows that join artifacts + artifact_status.
//
// dmm_* fields come from a LEFT JOIN on docker_manifest_meta and are populated
// only for ecosystem='docker' rows that have a sidecar; everything else maps
// to nil pointers / empty strings and is omitted from the JSON response.
type artifactDBRow struct {
	DBID             string     `db:"id"`
	model.Artifact
	Status            string     `db:"status"`
	QuarantineReason  string     `db:"quarantine_reason"`
	QuarantinedAt     *time.Time `db:"quarantined_at"`
	ReleasedAt        *time.Time `db:"released_at"`
	DMMTotalSizeBytes *int64     `db:"dmm_total_size_bytes"`
	DMMIsIndex        *bool      `db:"dmm_is_index"`
	DMMIsAttestation  *bool      `db:"dmm_is_attestation"`
	DMMMediaType      *string    `db:"dmm_media_type"`
	DMMLayerCount     *int       `db:"dmm_layer_count"`
}

// artifactStatusResponse is the nested status object the UI expects.
type artifactStatusResponse struct {
	Status           string     `json:"status"`
	QuarantineReason string     `json:"quarantine_reason,omitempty"`
	QuarantinedAt    *time.Time `json:"quarantined_at,omitempty"`
	ReleasedAt       *time.Time `json:"released_at,omitempty"`
}

// overrideInfoResponse is the JSON shape for active policy overrides.
type overrideInfoResponse struct {
	ID        int64      `json:"id" db:"id"`
	Scope     string     `json:"scope" db:"scope"`
	Reason    string     `json:"reason" db:"reason"`
	CreatedBy string     `json:"created_by" db:"created_by"`
	CreatedAt time.Time  `json:"created_at" db:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty" db:"expires_at"`
}

// artifactResponse is the JSON shape returned by list/get endpoints.
//
// image_size_bytes / is_index / is_attestation / media_type / layer_count are
// populated only for ecosystem='docker' rows that have a docker_manifest_meta
// sidecar. They are omitempty so non-docker rows don't carry empty docker keys.
type artifactResponse struct {
	ID             string                 `json:"id"`
	Ecosystem      string                 `json:"ecosystem"`
	Name           string                 `json:"name"`
	Version        string                 `json:"version"`
	UpstreamURL    string                 `json:"upstream_url"`
	SHA256         string                 `json:"sha256"`
	SizeBytes      int64                  `json:"size_bytes"`
	CachedAt       time.Time              `json:"cached_at"`
	LastAccessedAt time.Time              `json:"last_accessed_at"`
	StoragePath    string                 `json:"storage_path"`
	Status         artifactStatusResponse `json:"status"`
	HasOverride    bool                   `json:"has_override"`
	Licenses       []string               `json:"licenses,omitempty"`
	ImageSizeBytes *int64                 `json:"image_size_bytes,omitempty"`
	IsIndex        *bool                  `json:"is_index,omitempty"`
	IsAttestation  *bool                  `json:"is_attestation,omitempty"`
	MediaType      string                 `json:"media_type,omitempty"`
	LayerCount     *int                   `json:"layer_count,omitempty"`
	// Components whose latest SBOM scan lists this exact package version.
	// Informational; empty for projects without vulnerability scans.
	Components []component.ComponentRef `json:"components,omitempty"`
}

// artifactID extracts and URL-decodes the {id} route parameter.
// Artifact IDs contain colons (e.g. "pypi:requests:2.32.3") which get
// percent-encoded by browsers; Chi may return the raw encoded form.
func artifactID(r *http.Request) string {
	raw := chi.URLParam(r, "id")
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return raw
	}
	return decoded
}

func toArtifactResponse(row artifactDBRow) artifactResponse {
	resp := artifactResponse{
		ID:             row.DBID,
		Ecosystem:      row.Ecosystem,
		Name:           row.Name,
		Version:        row.Version,
		UpstreamURL:    row.UpstreamURL,
		SHA256:         row.SHA256,
		SizeBytes:      row.SizeBytes,
		CachedAt:       row.CachedAt,
		LastAccessedAt: row.LastAccessedAt,
		StoragePath:    row.StoragePath,
		Status: artifactStatusResponse{
			Status:           row.Status,
			QuarantineReason: row.QuarantineReason,
			QuarantinedAt:    row.QuarantinedAt,
			ReleasedAt:       row.ReleasedAt,
		},
		ImageSizeBytes: row.DMMTotalSizeBytes,
		IsIndex:        row.DMMIsIndex,
		IsAttestation:  row.DMMIsAttestation,
		LayerCount:     row.DMMLayerCount,
	}
	if row.DMMMediaType != nil {
		resp.MediaType = *row.DMMMediaType
	}
	return resp
}

type paginatedResponse struct {
	Data    any `json:"data"`
	Page    int `json:"page"`
	PerPage int `json:"per_page"`
	Total   int `json:"total"`
}

func parsePagination(q url.Values) (page, perPage int) {
	page, _ = strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	perPage, _ = strconv.Atoi(q.Get("per_page"))
	if perPage < 1 || perPage > 200 {
		perPage = 50
	}
	return page, perPage
}

const maxFilterLen = 256

// escapeLike escapes LIKE metacharacters (%, _, \) so they are treated as literals.
func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

// handleListArtifacts handles GET /api/v1/artifacts.
// Supports filtering by ecosystem, status, name (substring), version (substring)
// and component_id (artifacts listed in that component's latest SBOM).
func (s *Server) handleListArtifacts(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r.URL.Query())
	offset := (page - 1) * perPage

	// Parse filter parameters.
	ecosystem := r.URL.Query().Get("ecosystem")
	status := r.URL.Query().Get("status")
	name := r.URL.Query().Get("name")
	version := r.URL.Query().Get("version")

	// Validate input length.
	if len(name) > maxFilterLen {
		writeError(w, http.StatusBadRequest, "name filter too long")
		return
	}
	if len(version) > maxFilterLen {
		writeError(w, http.StatusBadRequest, "version filter too long")
		return
	}

	// Build dynamic WHERE clause.
	conditions := []string{}
	args := []any{}

	if raw := r.URL.Query().Get("component_id"); raw != "" {
		componentID, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || componentID <= 0 {
			writeError(w, http.StatusBadRequest, "invalid component_id")
			return
		}
		// Same match key as component.NormalizePackageRef: artifacts.name is
		// stored PEP 503-canonical for pypi, so LOWER() is sufficient here.
		// Disabled components are hidden from the column too.
		conditions = append(conditions, `EXISTS (SELECT 1 FROM component_packages cp
			JOIN components c ON c.id = cp.component_id
			WHERE cp.component_id = ? AND c.enabled = TRUE
			  AND cp.ecosystem = a.ecosystem
			  AND cp.name = LOWER(a.name) AND cp.version = a.version)`)
		args = append(args, componentID)
	}

	if ecosystem != "" {
		conditions = append(conditions, "a.ecosystem = ?")
		args = append(args, ecosystem)
	}
	if status != "" {
		if status == "PENDING_SCAN" {
			conditions = append(conditions, "s.artifact_id IS NULL")
		} else {
			conditions = append(conditions, "s.status = ?")
			args = append(args, status)
		}
	}
	if name != "" {
		conditions = append(conditions, `(a.name LIKE ? ESCAPE '\' OR a.id LIKE ? ESCAPE '\')`)
		escaped := "%" + escapeLike(name) + "%"
		args = append(args, escaped, escaped)
	}
	if version != "" {
		conditions = append(conditions, `a.version LIKE ? ESCAPE '\'`)
		args = append(args, "%"+escapeLike(version)+"%")
	}

	where := ""
	if len(conditions) > 0 {
		where = "WHERE " + strings.Join(conditions, " AND ")
	}

	// Count total matching rows.
	countQuery := `SELECT COUNT(*) FROM artifacts a LEFT JOIN artifact_status s ON a.id = s.artifact_id ` + where
	var total int
	if err := s.db.QueryRowContext(r.Context(), countQuery, args...).Scan(&total); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to count artifacts")
		return
	}

	// Query matching rows.
	//
	// LEFT JOIN docker_manifest_meta is a 1:1 PK→PK relationship (Postgres
	// produces a hash join with the same row count as the base query). Do NOT
	// follow the load-all-then-filter pattern used by sbom_metadata below for
	// licenses — that's an N+1 antipattern and is being tracked separately.
	selectQuery := `SELECT a.id, a.ecosystem, a.name, a.version, a.upstream_url, a.sha256,
		        a.size_bytes, a.cached_at, a.last_accessed_at, a.storage_path,
		        COALESCE(s.status, 'PENDING_SCAN') AS status,
		        COALESCE(s.quarantine_reason, '') AS quarantine_reason,
		        s.quarantined_at, s.released_at,
		        dmm.total_size_bytes AS dmm_total_size_bytes,
		        dmm.is_index         AS dmm_is_index,
		        dmm.is_attestation   AS dmm_is_attestation,
		        dmm.media_type       AS dmm_media_type,
		        dmm.layer_count      AS dmm_layer_count
		 FROM artifacts a
		 LEFT JOIN artifact_status s ON a.id = s.artifact_id
		 LEFT JOIN docker_manifest_meta dmm ON a.id = dmm.artifact_id
		 ` + where + `
		 ORDER BY a.name ASC, a.version ASC
		 LIMIT ? OFFSET ?`
	selectArgs := append(args, perPage, offset) //nolint:gocritic

	rows, err := s.db.QueryxContext(r.Context(), selectQuery, selectArgs...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to query artifacts")
		return
	}
	defer rows.Close()

	items := make([]artifactResponse, 0, perPage)
	for rows.Next() {
		var row artifactDBRow
		if err := rows.StructScan(&row); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to scan artifact row")
			return
		}
		items = append(items, toArtifactResponse(row))
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "error iterating artifact rows")
		return
	}

	// Batch-check which artifacts have active overrides.
	if len(items) > 0 {
		now := time.Now().UTC()
		overrideSet := make(map[string]bool)
		oRows, oErr := s.db.QueryxContext(r.Context(),
			`SELECT DISTINCT ecosystem, name, version
			 FROM policy_overrides
			 WHERE revoked = FALSE
			   AND (expires_at IS NULL OR expires_at > ?)`, now)
		if oErr == nil {
			defer oRows.Close()
			for oRows.Next() {
				var eco, nm, ver string
				if err := oRows.Scan(&eco, &nm, &ver); err == nil {
					overrideSet[eco+":"+nm+":"+ver] = true
					if ver == "" {
						overrideSet[eco+":"+nm+":"] = true // package-scope
					}
				}
			}
		}
		for i := range items {
			key := items[i].Ecosystem + ":" + items[i].Name + ":" + items[i].Version
			pkgKey := items[i].Ecosystem + ":" + items[i].Name + ":"
			items[i].HasOverride = overrideSet[key] || overrideSet[pkgKey]
		}
	}

	// Batch-load SBOM licenses for all artifacts in the page.
	if len(items) > 0 {
		licMap := make(map[string]string) // artifact_id → licenses_json
		lRows, lErr := s.db.QueryxContext(r.Context(),
			`SELECT artifact_id, licenses_json FROM sbom_metadata WHERE licenses_json != '[]'`)
		if lErr == nil {
			defer lRows.Close()
			for lRows.Next() {
				var aid, lj string
				if err := lRows.Scan(&aid, &lj); err == nil {
					licMap[aid] = lj
				}
			}
		}
		for i := range items {
			if lj, ok := licMap[items[i].ID]; ok {
				var lics []string
				if json.Unmarshal([]byte(lj), &lics) == nil && len(lics) > 0 {
					items[i].Licenses = lics
				}
			}
		}
	}

	// Batch-load owning components for the visible page (one query).
	if len(items) > 0 {
		refs := make([]component.PackageRef, len(items))
		for i := range items {
			refs[i] = component.NormalizePackageRef(items[i].Ecosystem, items[i].Name, items[i].Version)
		}
		byRef, cErr := component.NewStore(s.db).ComponentsForPackages(r.Context(), refs)
		if cErr != nil {
			log.Warn().Err(cErr).Msg("artifacts: component lookup failed")
		}
		for i := range items {
			items[i].Components = byRef[refs[i]]
		}
	}

	writeJSON(w, http.StatusOK, paginatedResponse{
		Data:    items,
		Page:    page,
		PerPage: perPage,
		Total:   total,
	})
}

// handleGetArtifact handles GET /api/v1/artifacts/{id}.
func (s *Server) handleGetArtifact(w http.ResponseWriter, r *http.Request) {
	id := artifactID(r)

	var row artifactDBRow
	err := s.db.QueryRowxContext(r.Context(),
		`SELECT a.id, a.ecosystem, a.name, a.version, a.upstream_url, a.sha256,
		        a.size_bytes, a.cached_at, a.last_accessed_at, a.storage_path,
		        COALESCE(s.status, 'PENDING_SCAN') AS status,
		        COALESCE(s.quarantine_reason, '') AS quarantine_reason,
		        s.quarantined_at, s.released_at,
		        dmm.total_size_bytes AS dmm_total_size_bytes,
		        dmm.is_index         AS dmm_is_index,
		        dmm.is_attestation   AS dmm_is_attestation,
		        dmm.media_type       AS dmm_media_type,
		        dmm.layer_count      AS dmm_layer_count
		 FROM artifacts a
		 LEFT JOIN artifact_status s ON a.id = s.artifact_id
		 LEFT JOIN docker_manifest_meta dmm ON a.id = dmm.artifact_id
		 WHERE a.id = ?`, id).StructScan(&row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "artifact not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to query artifact")
		return
	}

	// Fetch scan results for the detail view.
	scanRows, err := s.db.QueryxContext(r.Context(),
		`SELECT id, artifact_id, scanned_at, scanner_name, scanner_version,
		        verdict, confidence, findings_json, duration_ms
		 FROM scan_results
		 WHERE artifact_id = ?
		 ORDER BY scanned_at DESC`, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to query scan results")
		return
	}
	defer scanRows.Close()

	scanResults := make([]model.ScanResult, 0)
	for scanRows.Next() {
		var sr model.ScanResult
		if err := scanRows.StructScan(&sr); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to scan result row")
			return
		}
		scanResults = append(scanResults, sr)
	}

	// Fetch active policy overrides for this artifact.
	overrideRows, err := s.db.QueryxContext(r.Context(),
		`SELECT id, scope, reason, created_by, created_at, expires_at
		 FROM policy_overrides
		 WHERE ecosystem = ? AND name = ? AND revoked = FALSE
		   AND (expires_at IS NULL OR expires_at > ?)
		   AND (scope = 'package' OR version = ?)
		 ORDER BY created_at DESC
		 LIMIT 100`, row.Ecosystem, row.Name, time.Now().UTC(), row.Version)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to query overrides")
		return
	}
	defer overrideRows.Close()

	activeOverrides := make([]overrideInfoResponse, 0)
	for overrideRows.Next() {
		var o overrideInfoResponse
		if err := overrideRows.StructScan(&o); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to scan override row")
			return
		}
		activeOverrides = append(activeOverrides, o)
	}

	resp := toArtifactResponse(row)
	type detailResponse struct {
		artifactResponse
		ScanResults     []model.ScanResult    `json:"scan_results"`
		ActiveOverrides []overrideInfoResponse `json:"active_overrides"`
	}
	writeJSON(w, http.StatusOK, detailResponse{
		artifactResponse: resp,
		ScanResults:      scanResults,
		ActiveOverrides:  activeOverrides,
	})
}

// handleGetArtifactScanResults handles GET /api/v1/artifacts/{id}/scan-results.
func (s *Server) handleGetArtifactScanResults(w http.ResponseWriter, r *http.Request) {
	id := artifactID(r)

	// Verify artifact exists.
	var count int
	if err := s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM artifacts WHERE id = ?`, id).Scan(&count); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check artifact existence")
		return
	}
	if count == 0 {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}

	rows, err := s.db.QueryxContext(r.Context(),
		`SELECT id, artifact_id, scanned_at, scanner_name, scanner_version,
		        verdict, confidence, findings_json, duration_ms
		 FROM scan_results
		 WHERE artifact_id = ?
		 ORDER BY scanned_at DESC`, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to query scan results")
		return
	}
	defer rows.Close()

	results := make([]model.ScanResult, 0)
	for rows.Next() {
		var sr model.ScanResult
		if err := rows.StructScan(&sr); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to scan result row")
			return
		}
		results = append(results, sr)
	}
	if err := rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "error iterating scan result rows")
		return
	}

	writeJSON(w, http.StatusOK, results)
}

// handleRescanArtifact handles POST /api/v1/artifacts/{id}/rescan.
func (s *Server) handleRescanArtifact(w http.ResponseWriter, r *http.Request) {
	id := artifactID(r)
	now := time.Now().UTC()

	var count int
	if err := s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM artifacts WHERE id = ?`, id).Scan(&count); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check artifact existence")
		return
	}
	if count == 0 {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}

	tx, err := s.db.BeginTxx(r.Context(), nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin transaction")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	_, err = tx.ExecContext(r.Context(),
		`INSERT INTO artifact_status (artifact_id, status, rescan_due_at)
		 VALUES (?, 'PENDING_SCAN', ?)
		 ON CONFLICT(artifact_id) DO UPDATE SET status='PENDING_SCAN', rescan_due_at=excluded.rescan_due_at`,
		id, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to queue rescan")
		return
	}

	userEmail := userEmailFromRequest(r)
	_, err = tx.ExecContext(r.Context(),
		`INSERT INTO audit_log (ts, event_type, artifact_id, reason, user_email)
		 VALUES (?, ?, ?, 'manual rescan via API', ?)`,
		now, string(model.EventRescanQueued), id, userEmail)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to write audit log")
		return
	}

	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to commit transaction")
		return
	}
	adapter.DispatchAlert(model.AuditEntry{
		EventType:  model.EventRescanQueued,
		ArtifactID: id,
		Reason:     "manual rescan via API",
		UserEmail:  userEmail,
	})

	// Wake up the rescan scheduler immediately.
	if s.onRescanQueued != nil {
		s.onRescanQueued()
	}

	writeJSON(w, http.StatusAccepted, map[string]string{
		"status":      "PENDING_SCAN",
		"artifact_id": id,
		"message":     "rescan queued",
	})
}

// handleQuarantineArtifact handles POST /api/v1/artifacts/{id}/quarantine.
func (s *Server) handleQuarantineArtifact(w http.ResponseWriter, r *http.Request) {
	id := artifactID(r)
	now := time.Now().UTC()

	var count int
	if err := s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM artifacts WHERE id = ?`, id).Scan(&count); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check artifact existence")
		return
	}
	if count == 0 {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}

	tx, err := s.db.BeginTxx(r.Context(), nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin transaction")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	_, err = tx.ExecContext(r.Context(),
		`INSERT INTO artifact_status (artifact_id, status, quarantined_at)
		 VALUES (?, 'QUARANTINED', ?)
		 ON CONFLICT(artifact_id) DO UPDATE SET status='QUARANTINED', quarantined_at=excluded.quarantined_at`,
		id, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to quarantine artifact")
		return
	}

	userEmail := userEmailFromRequest(r)
	_, err = tx.ExecContext(r.Context(),
		`INSERT INTO audit_log (ts, event_type, artifact_id, reason, user_email)
		 VALUES (?, 'QUARANTINED', ?, 'manual quarantine via API', ?)`,
		now, id, userEmail)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to write audit log")
		return
	}

	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to commit transaction")
		return
	}
	adapter.DispatchAlert(model.AuditEntry{
		EventType:  model.EventQuarantined,
		ArtifactID: id,
		Reason:     "manual quarantine via API",
		UserEmail:  userEmail,
	})

	writeJSON(w, http.StatusOK, map[string]string{
		"status":      "QUARANTINED",
		"artifact_id": id,
	})
}

// handleReleaseArtifact handles POST /api/v1/artifacts/{id}/release.
//
// License-block guard: if the artifact's current quarantine_reason matches
// isLicenseQuarantineReason, the global release is refused with 409. License
// decisions are project-scoped (project A may block GPL-3.0, project B may
// allow it), so a global override has the wrong blast radius. The response
// body's `next_action` points the operator at the per-project override flow.
func (s *Server) handleReleaseArtifact(w http.ResponseWriter, r *http.Request) {
	id := artifactID(r)
	now := time.Now().UTC()

	// Look up the artifact's canonical ecosystem, name, and version from the DB
	// (not from the ID string, which uses sanitized names like "remix-run_router"
	// instead of the original "@remix-run/router").
	var artEcosystem, artName, artVersion string
	err := s.db.QueryRowContext(r.Context(),
		`SELECT ecosystem, name, version FROM artifacts WHERE id = ?`, id,
	).Scan(&artEcosystem, &artName, &artVersion)
	if err != nil {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}

	// License-block branch: refuse the global release with a project-scope hint.
	// The caller is expected to open the project that pulled this artifact and
	// release it from there via POST /api/v1/projects/{id}/overrides.
	var quarReason sql.NullString
	_ = s.db.QueryRowContext(r.Context(),
		`SELECT quarantine_reason FROM artifact_status WHERE artifact_id = ?`, id,
	).Scan(&quarReason)
	if quarReason.Valid && isLicenseQuarantineReason(quarReason.String) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "license_block_requires_project_scope",
			"next_action": map[string]string{
				"type":     "release_per_project",
				"endpoint": "/api/v1/projects/{id}/overrides",
				"method":   "POST",
				"hint":     "open the project that pulled this artifact and release from there",
			},
		})
		return
	}

	// Typosquat pre-scan synthesizes artifact rows with version=adapter.TyposquatPlaceholderVersion
	// for name-only blocks (e.g. npm metadata fetches). Releasing such a row
	// must create a package-scoped override — there is no real version to pin.
	overrideScope := "version"
	overrideVersion := artVersion
	if artVersion == adapter.TyposquatPlaceholderVersion {
		overrideScope = "package"
		overrideVersion = ""
	}

	tx, err := s.db.BeginTxx(r.Context(), nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin transaction")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	// Create policy override (unique index prevents duplicates for active overrides)
	userEmail := userEmailFromRequest(r)
	var overrideID int64
	_, _ = tx.ExecContext(r.Context(),
		`INSERT INTO policy_overrides (ecosystem, name, version, scope, reason, created_by, created_at, revoked)
		 VALUES (?, ?, ?, ?, 'manual release', ?, ?, FALSE)
		 ON CONFLICT DO NOTHING`,
		artEcosystem, artName, overrideVersion, overrideScope, userEmail, now)
	err = tx.QueryRowxContext(r.Context(),
		`SELECT id FROM policy_overrides
		 WHERE ecosystem = ? AND name = ? AND version = ? AND scope = ? AND revoked = FALSE`,
		artEcosystem, artName, overrideVersion, overrideScope).Scan(&overrideID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to resolve override")
		return
	}

	_, err = tx.ExecContext(r.Context(),
		`INSERT INTO artifact_status (artifact_id, status, released_at)
		 VALUES (?, 'CLEAN', ?)
		 ON CONFLICT(artifact_id) DO UPDATE SET
		     status='CLEAN',
		     released_at=excluded.released_at,
		     quarantine_reason='',
		     quarantined_at=NULL,
		     rescan_due_at=NULL`,
		id, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to release artifact")
		return
	}

	_, err = tx.ExecContext(r.Context(),
		`INSERT INTO audit_log (ts, event_type, artifact_id, reason, user_email)
		 VALUES (?, 'RELEASED', ?, ?, ?)`,
		now, id, fmt.Sprintf("manual release, override #%d", overrideID), userEmail)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to write audit log")
		return
	}

	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to commit transaction")
		return
	}
	adapter.DispatchAlert(model.AuditEntry{
		EventType:  model.EventReleased,
		ArtifactID: id,
		Reason:     fmt.Sprintf("manual release, override #%d", overrideID),
		UserEmail:  userEmail,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "CLEAN",
		"artifact_id": id,
		"override_id": overrideID,
	})
}

// handleDeleteArtifact handles DELETE /api/v1/artifacts/{id}.
// Purges the artifact from cache and DB (scan_results, artifact_status, artifacts).
// This is the only resolution for SHA256 integrity violations.
func (s *Server) handleDeleteArtifact(w http.ResponseWriter, r *http.Request) {
	id := artifactID(r)

	// 1. Check artifact exists (before transaction, using GateDB with rebind).
	var count int
	if err := s.db.QueryRowContext(r.Context(), s.db.Rebind(`SELECT COUNT(*) FROM artifacts WHERE id = ?`), id).Scan(&count); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check artifact existence")
		return
	}
	if count == 0 {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}

	// 2. Delete from cache (non-fatal if not found).
	if err := s.cacheStore.Delete(r.Context(), id); err != nil {
		log.Warn().Err(err).Str("artifact", id).Msg("delete: cache delete failed (may already be evicted)")
	}

	// 3. Delete from DB in transaction.
	tx, err := s.db.BeginTxx(r.Context(), nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin transaction")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	// Delete in FK order: referencing tables first, then artifacts.
	_, _ = tx.ExecContext(r.Context(), s.db.Rebind(`DELETE FROM version_diff_results WHERE artifact_id = ? OR previous_artifact = ?`), id, id)
	_, _ = tx.ExecContext(r.Context(), s.db.Rebind(`UPDATE docker_tags SET artifact_id = NULL WHERE artifact_id = ?`), id)
	_, _ = tx.ExecContext(r.Context(), s.db.Rebind(`DELETE FROM scan_results WHERE artifact_id = ?`), id)
	_, _ = tx.ExecContext(r.Context(), s.db.Rebind(`DELETE FROM artifact_status WHERE artifact_id = ?`), id)
	_, err = tx.ExecContext(r.Context(), s.db.Rebind(`DELETE FROM artifacts WHERE id = ?`), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete artifact")
		return
	}

	// Audit log.
	userEmail := userEmailFromRequest(r)
	_, _ = tx.ExecContext(r.Context(), s.db.Rebind(
		`INSERT INTO audit_log (ts, event_type, artifact_id, reason, user_email)
		 VALUES (?, ?, ?, ?, ?)`),
		time.Now().UTC(), string(model.EventArtifactDeleted), id, "admin deletion", userEmail)

	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to commit deletion")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"status":   "deleted",
		"artifact": id,
	})
}

// userEmailFromRequest extracts the authenticated user's email from the request context.
// Returns an empty string when auth is disabled or no user is present.
func userEmailFromRequest(r *http.Request) string {
	if user := auth.UserFromContext(r.Context()); user != nil {
		return user.Email
	}
	return ""
}
