package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// artifactDBRow is used for scanning DB rows that join artifacts + artifact_status.
//
// dmm_* fields come from a LEFT JOIN on docker_manifest_meta and are populated
// only for ecosystem='docker' rows that have a sidecar; everything else maps
// to nil pointers / empty strings and is omitted from the JSON response.
type artifactDBRow struct {
	DBID string `db:"id"`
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
	ProjectID *int64     `json:"project_id" db:"project_id"`
	Kind      string     `json:"kind" db:"kind"`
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

const (
	defaultPerPage = 50
	maxPerPage     = 200
)

func parsePagination(q url.Values) (page, perPage int) {
	page, _ = strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	perPage, _ = strconv.Atoi(q.Get("per_page"))
	if perPage < 1 || perPage > maxPerPage {
		perPage = defaultPerPage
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

	// No capacity hint from perPage: append grows to at most maxPerPage rows.
	items := []artifactResponse{}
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
			 WHERE revoked = FALSE AND project_id IS NOT NULL
			   AND (expires_at IS NULL OR expires_at > ?)`, now)
		if oErr == nil {
			defer oRows.Close()
			for oRows.Next() {
				var eco, nm, ver string
				if err := oRows.Scan(&eco, &nm, &ver); err == nil {
					nm = scanner.CanonicalPackageName(scanner.Ecosystem(eco), nm)
					overrideSet[eco+":"+nm+":"+ver] = true
					if ver == "" {
						overrideSet[eco+":"+nm+":"] = true // package-scope
					}
				}
			}
		}
		for i := range items {
			canon := scanner.CanonicalPackageName(scanner.Ecosystem(items[i].Ecosystem), items[i].Name)
			key := items[i].Ecosystem + ":" + canon + ":" + items[i].Version
			pkgKey := items[i].Ecosystem + ":" + canon + ":"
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
		byRef, cErr := component.NewStore(s.db).ComponentsForPackages(r.Context(), refs, nil) // global list: every project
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
		`SELECT id, project_id, kind, scope, reason, created_by, created_at, expires_at
		 FROM policy_overrides
		 WHERE ecosystem = ? AND `+policy.OverrideNameColumn(scanner.Ecosystem(row.Ecosystem))+` = ? AND revoked = FALSE AND project_id IS NOT NULL
		   AND (expires_at IS NULL OR expires_at > ?)
		   AND (scope = 'package' OR `+policy.OverrideVersionColumn(scanner.Ecosystem(row.Ecosystem))+` = ?)
		 ORDER BY created_at DESC
		 LIMIT 100`, row.Ecosystem, scanner.CanonicalPackageName(scanner.Ecosystem(row.Ecosystem), row.Name), time.Now().UTC(),
		scanner.CanonicalVersion(scanner.Ecosystem(row.Ecosystem), row.Version))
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

	usedBy, err := s.artifactUsedByProjects(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to query project usage")
		return
	}

	resp := toArtifactResponse(row)
	// Same meaning as the list endpoint: any active per-project override.
	resp.HasOverride = len(activeOverrides) > 0
	type detailResponse struct {
		artifactResponse
		ScanResults     []model.ScanResult     `json:"scan_results"`
		ActiveOverrides []overrideInfoResponse `json:"active_overrides"`
		UsedByProjects  []projectUsageResponse `json:"used_by_projects"`
	}
	writeJSON(w, http.StatusOK, detailResponse{
		artifactResponse: resp,
		ScanResults:      scanResults,
		ActiveOverrides:  activeOverrides,
		UsedByProjects:   usedBy,
	})
}

// projectUsageResponse names a project that requested an artifact.
type projectUsageResponse struct {
	ID          int64     `json:"id" db:"id"`
	Label       string    `json:"label" db:"label"`
	DisplayName string    `json:"display_name" db:"display_name"`
	LastUsedAt  time.Time `json:"last_used_at" db:"last_used_at"`
}

// artifactUsedByProjects returns the enabled projects that requested the
// artifact, most recently used first (from artifact_project_usage). The release dialog
// offers them first in its project picker.
func (s *Server) artifactUsedByProjects(ctx context.Context, artifactID string) ([]projectUsageResponse, error) {
	rows, err := s.db.QueryxContext(ctx,
		`SELECT p.id, p.label, p.display_name, u.last_used_at
		   FROM artifact_project_usage u
		   JOIN projects p ON p.id = u.project_id
		  WHERE u.artifact_id = ? AND p.enabled = TRUE
		  ORDER BY u.last_used_at DESC, p.label ASC
		  LIMIT 100`, artifactID)
	if err != nil {
		return nil, fmt.Errorf("querying project usage of %s: %w", artifactID, err)
	}
	defer rows.Close()
	out := make([]projectUsageResponse, 0)
	for rows.Next() {
		var u projectUsageResponse
		if err := rows.StructScan(&u); err != nil {
			return nil, fmt.Errorf("scanning project usage of %s: %w", artifactID, err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating project usage of %s: %w", artifactID, err)
	}
	return out, nil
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
	// A later scan must not overwrite a hard quarantine (ADR-023).
	var curStatus, curReason sql.NullString
	err := s.db.QueryRowContext(r.Context(),
		`SELECT status, quarantine_reason FROM artifact_status WHERE artifact_id = ?`, id,
	).Scan(&curStatus, &curReason)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusServiceUnavailable, "failed to read artifact status")
		return
	}
	if curStatus.String == string(model.StatusQuarantined) && model.IsHardQuarantine(curReason.String) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":  "hard_quarantine",
			"reason": curReason.String,
		})
		return
	}

	tx, err := s.db.BeginTxx(r.Context(), nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin transaction")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	queued, err := queueManualRescan(r.Context(), tx, id, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to queue rescan")
		return
	}
	if !queued {
		// A hard quarantine landed between the check above and the upsert.
		writeJSON(w, http.StatusConflict, map[string]any{"error": "hard_quarantine"})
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

// queueManualRescan sets the artifact to PENDING_SCAN. The upsert skips a
// hard quarantine (ADR-023), so a hard quarantine written after the handler's
// check survives; queued is false in that case.
func queueManualRescan(ctx context.Context, tx *config.GateTx, id string, now time.Time) (queued bool, err error) {
	res, err := tx.ExecContext(ctx,
		`INSERT INTO artifact_status (artifact_id, status, rescan_due_at)
		 VALUES (?, 'PENDING_SCAN', ?)
		 ON CONFLICT(artifact_id) DO UPDATE SET status='PENDING_SCAN', rescan_due_at=excluded.rescan_due_at, rescan_attempts=0
		 WHERE NOT (artifact_status.status = 'QUARANTINED'
		            AND (artifact_status.quarantine_reason IS NULL
		                 OR NOT (`+model.SQLIsSoftQuarantine("artifact_status.quarantine_reason")+`)))`,
		id, now)
	if err != nil {
		return false, fmt.Errorf("queueing rescan for %s: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("queueing rescan for %s: %w", id, err)
	}
	return n > 0, nil
}

// handleQuarantineArtifact handles POST /api/v1/artifacts/{id}/quarantine.
//
// The optional body {"scope": "file" | "version"} selects what is
// quarantined. "file" (default) quarantines the artifact itself. "version"
// is accepted for a per-file Maven artifact only
// (<eco>:<group>:<artifact>:<version>:<filename>): the hard manual quarantine
// goes on the GAV row <eco>:<group>:<artifact>:<version> (created when
// missing), which the Maven adapter enforces for every file of the version
// (#411). Every quarantine written here is hard (ADR-023).
func (s *Server) handleQuarantineArtifact(w http.ResponseWriter, r *http.Request) {
	id := artifactID(r)
	now := time.Now().UTC()

	var body struct {
		Scope string `json:"scope"`
	}
	// Decode whenever there is a body: a chunked request has ContentLength
	// -1, and gating on ContentLength > 0 would silently turn its
	// {"scope":"version"} into the default "file". An empty body is io.EOF.
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	if body.Scope != "" && body.Scope != "file" && body.Scope != "version" {
		writeError(w, http.StatusBadRequest, `scope must be "file" or "version"`)
		return
	}
	var gav *model.MavenID
	if body.Scope == "version" {
		m, ok := model.ParseMavenArtifactID(id)
		if !ok {
			writeError(w, http.StatusBadRequest, `scope "version" is supported only for a per-file Maven artifact (<eco>:<groupId>:<artifactId>:<version>:<filename>)`)
			return
		}
		gav = &m
	}

	var count int
	if err := s.db.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM artifacts WHERE id = ?`, id).Scan(&count); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to check artifact existence")
		return
	}
	if count == 0 {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}
	reasonText := manualQuarantineReason
	if gav != nil {
		id = gav.GAVID()
		reasonText = manualQuarantineReason + " (all files of the version)"
	}
	// A later scan must not overwrite a hard quarantine (ADR-023).
	var curStatus, curReason sql.NullString
	err := s.db.QueryRowContext(r.Context(),
		`SELECT status, quarantine_reason FROM artifact_status WHERE artifact_id = ?`, id,
	).Scan(&curStatus, &curReason)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusServiceUnavailable, "failed to read artifact status")
		return
	}
	if curStatus.String == string(model.StatusQuarantined) && model.IsHardQuarantine(curReason.String) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":  "hard_quarantine",
			"reason": curReason.String,
		})
		return
	}

	tx, err := s.db.BeginTxx(r.Context(), nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin transaction")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	if gav != nil {
		// The GAV row carries no file: empty sha256 and upstream URL, like the
		// typosquat placeholder rows. An existing (legacy) GAV row is kept.
		_, err = tx.ExecContext(r.Context(),
			`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			 VALUES (?, ?, ?, ?, '', '', 0, ?, ?, '')
			 ON CONFLICT (id) DO NOTHING`,
			id, gav.Ecosystem, gav.Name(), gav.Version, now, now)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to create version row")
			return
		}
	}

	_, err = tx.ExecContext(r.Context(),
		`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at)
		 VALUES (?, 'QUARANTINED', ?, ?)
		 ON CONFLICT(artifact_id) DO UPDATE SET status='QUARANTINED', quarantine_reason=excluded.quarantine_reason, quarantined_at=excluded.quarantined_at`,
		id, reasonText, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to quarantine artifact")
		return
	}

	userEmail := userEmailFromRequest(r)
	_, err = tx.ExecContext(r.Context(),
		`INSERT INTO audit_log (ts, event_type, artifact_id, reason, user_email)
		 VALUES (?, 'QUARANTINED', ?, ?, ?)`,
		now, id, reasonText, userEmail)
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
		Reason:     reasonText,
		UserEmail:  userEmail,
	})

	scope := "file"
	if gav != nil {
		scope = "version"
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":      "QUARANTINED",
		"artifact_id": id,
		"scope":       scope,
	})
}

// manualQuarantineReason marks an admin quarantine as hard (ADR-023).
const manualQuarantineReason = model.HardQuarantinePrefixManual + " via API"

// handleReleaseArtifact handles POST /api/v1/artifacts/{id}/release.
//
// Release is per project (ADR-023). The body must name a project:
// {"project_id": N, "reason": "..."}. The handler creates a project ALLOW
// override for the artifact and leaves the shared artifact_status unchanged,
// so other projects stay blocked. A hard quarantine (integrity, tag
// mutability, sandbox, manual) cannot be released: the handler returns 409.
func (s *Server) handleReleaseArtifact(w http.ResponseWriter, r *http.Request) {
	id := artifactID(r)
	now := time.Now().UTC()

	var body struct {
		ProjectID int64  `json:"project_id"`
		Reason    string `json:"reason"`
	}
	// Decode whenever there is a body (a chunked request has ContentLength
	// -1); an empty body is io.EOF and keeps the defaults.
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	if body.ProjectID <= 0 {
		writeError(w, http.StatusBadRequest, errProjectRequired.Error())
		return
	}
	if body.Reason == "" {
		body.Reason = "manual release"
	}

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
	if refuseLegacyDockerOverride(w, artEcosystem, artName) {
		return
	}
	if !s.requireProject(w, r, body.ProjectID) {
		return
	}

	var (
		curStatus  sql.NullString
		quarReason sql.NullString
	)
	err = s.db.QueryRowContext(r.Context(),
		`SELECT status, quarantine_reason FROM artifact_status WHERE artifact_id = ?`, id,
	).Scan(&curStatus, &quarReason)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusServiceUnavailable, "failed to read artifact status")
		return
	}
	if curStatus.String == string(model.StatusQuarantined) && model.IsHardQuarantine(quarReason.String) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":  "hard_quarantine",
			"reason": quarReason.String,
			"next_action": map[string]string{
				"hint": "a hard quarantine blocks every project and cannot be released or rescanned; delete the artifact to re-fetch it",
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

	tx, err := beginOverrideWriteTx(r.Context(), s.db)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to begin transaction")
		return
	}
	defer tx.Rollback() //nolint:errcheck

	// DENY beats ALLOW within a project (ADR-023): an ALLOW override behind an
	// active DENY would not release anything, so refuse instead of reporting
	// a release that does not take effect.
	var denyID int64
	err = tx.QueryRowContext(r.Context(),
		`SELECT id FROM policy_overrides
		  WHERE project_id = ? AND ecosystem = ? AND `+policy.OverrideNameColumn(scanner.Ecosystem(artEcosystem))+` = ? AND kind = 'deny' AND revoked = FALSE
		    AND (expires_at IS NULL OR expires_at > ?)
		    AND (scope = 'package' OR (scope = 'version' AND `+policy.OverrideVersionColumn(scanner.Ecosystem(artEcosystem))+` = ?))
		  ORDER BY created_at DESC, id DESC LIMIT 1`,
		body.ProjectID, artEcosystem, scanner.CanonicalPackageName(scanner.Ecosystem(artEcosystem), artName), now,
		scanner.CanonicalVersion(scanner.Ecosystem(artEcosystem), artVersion),
	).Scan(&denyID)
	switch {
	case err == nil:
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":            "project_deny_override",
			"message":          fmt.Sprintf("project %d has an active DENY override #%d for this artifact; DENY wins over a release, revoke the DENY override first", body.ProjectID, denyID),
			"deny_override_id": denyID,
		})
		return
	case !errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusServiceUnavailable, "failed to read project overrides")
		return
	}

	userEmail := userEmailFromRequest(r)
	ov, err := upsertProjectOverride(r.Context(), tx, projectOverrideRow{
		ProjectID: body.ProjectID, Ecosystem: artEcosystem, Name: artName, Version: overrideVersion,
		Scope: overrideScope, Kind: "allow", Reason: body.Reason, CreatedBy: overrideAuthor(r), CreatedAt: now,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to resolve override")
		return
	}
	overrideID := ov.ID

	reason := fmt.Sprintf("released for project %d, override #%d", body.ProjectID, overrideID)
	_, err = tx.ExecContext(r.Context(),
		`INSERT INTO audit_log (ts, event_type, artifact_id, project_id, reason, user_email)
		 VALUES (?, 'RELEASED', ?, ?, ?, ?)`,
		now, id, body.ProjectID, reason, userEmail)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to write audit log")
		return
	}

	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to commit transaction")
		return
	}
	projectID := body.ProjectID
	adapter.DispatchAlert(model.AuditEntry{
		EventType:  model.EventReleased,
		ArtifactID: id,
		ProjectID:  &projectID,
		Reason:     reason,
		UserEmail:  userEmail,
	})

	status := curStatus.String
	if status == "" {
		status = string(model.StatusPendingScan)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      status,
		"artifact_id": id,
		"project_id":  body.ProjectID,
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

// refuseLegacyDockerOverride answers 409 for a Docker artifact row under a
// legacy (pre-#414/#415) name. Such rows stay only as history after data
// migrations 050/051; no request uses their id any more, so an override
// created from one would be stored and never apply (#415).
func refuseLegacyDockerOverride(w http.ResponseWriter, ecosystem, name string) bool {
	if scanner.BaseEcosystem(scanner.Ecosystem(ecosystem)) != scanner.EcosystemDocker {
		return false
	}
	if err := scanner.ValidatePackageName(scanner.Ecosystem(ecosystem), name); err == nil {
		return false
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":   "legacy_docker_artifact",
		"message": fmt.Sprintf("%q is a legacy Docker artifact name kept as history; pulls use the new id, so an override on it would never apply. Open the image's current artifact (name starting with _pull_ or _push_) or pull it again, and create the override there", name),
	})
	return true
}
