package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
)

// overrideTarget is the part of an override that decides which components
// pull in the overridden package.
type overrideTarget struct {
	ProjectID *int64
	Ecosystem string
	Name      string
	Version   string
	Scope     string
}

// componentsForOverrides returns, per target (same order), the enabled
// components of the override's own project whose latest SBOM lists the
// overridden package. Package-scope overrides match any version. One
// ComponentsForPackages batch for the whole slice, filtered in SQL to the
// targets' own projects (other projects' components are never loaded); the
// per-target pairing below keeps each override to its own project. Legacy
// global rows (no project) get no components. Never returns nil
// entries, so the JSON field is always an array. A lookup failure is logged
// and yields empty lists: the column is informational only.
func (s *Server) componentsForOverrides(ctx context.Context, targets []overrideTarget) [][]component.ComponentRef {
	out := make([][]component.ComponentRef, len(targets))
	for i := range out {
		out[i] = []component.ComponentRef{}
	}
	if len(targets) == 0 {
		return out
	}
	refs := make([]component.PackageRef, len(targets))
	projectIDs := make([]int64, 0, len(targets))
	seenProject := make(map[int64]struct{}, len(targets))
	for i, t := range targets {
		version := t.Version
		if t.Scope == "package" {
			version = ""
		}
		refs[i] = component.NormalizePackageRef(t.Ecosystem, t.Name, version)
		if t.ProjectID != nil {
			if _, dup := seenProject[*t.ProjectID]; !dup {
				seenProject[*t.ProjectID] = struct{}{}
				projectIDs = append(projectIDs, *t.ProjectID)
			}
		}
	}
	if len(projectIDs) == 0 {
		return out // only legacy global rows: nothing can match
	}
	byRef, err := component.NewStore(s.db).ComponentsForPackages(ctx, refs, projectIDs)
	if err != nil {
		log.Warn().Err(err).Msg("api: override component lookup failed")
		return out
	}
	for i, t := range targets {
		if t.ProjectID == nil {
			continue // legacy global row: no owning project
		}
		for _, c := range byRef[refs[i]] {
			if c.ProjectID == *t.ProjectID {
				out[i] = append(out[i], c)
			}
		}
	}
	return out
}

// projectCVEIgnore is one active CVE ignore of a project's component, as
// returned by GET /api/v1/projects/{id}/exceptions.
type projectCVEIgnore struct {
	ID                   int64      `db:"id" json:"id"`
	ComponentID          int64      `db:"component_id" json:"component_id"`
	ComponentName        string     `db:"component_name" json:"component_name"`
	ComponentDisplayName string     `db:"component_display_name" json:"component_display_name,omitempty"`
	// ComponentEnabled is false for a disabled component: its ignores are
	// still listed (marked, not hidden) so nothing disappears silently.
	ComponentEnabled bool `db:"component_enabled" json:"component_enabled"`
	CVEID                string     `db:"cve_id" json:"cve_id"`
	PackageName          string     `db:"package_name" json:"package_name"`
	PackageVersion       string     `db:"package_version" json:"package_version,omitempty"`
	Reason               string     `db:"reason" json:"reason"`
	CreatedByEmail       string     `db:"created_by_email" json:"created_by_email"`
	CreatedAt            time.Time  `db:"created_at" json:"created_at"`
	ExpiresAt            *time.Time `db:"expires_at" json:"expires_at,omitempty"`
}

// listProjectCVEIgnores returns the active (not revoked, not expired) CVE ignores of every
// component of the project in a single query.
func (s *Server) listProjectCVEIgnores(ctx context.Context, projectID int64) ([]projectCVEIgnore, error) {
	out := []projectCVEIgnore{}
	err := s.db.SelectContext(ctx, &out,
		`SELECT ci.id, ci.component_id, c.name AS component_name,
		        COALESCE(c.display_name, '') AS component_display_name,
		        c.enabled AS component_enabled,
		        ci.cve_id, ci.package_name, COALESCE(ci.package_version, '') AS package_version,
		        ci.reason, ci.created_by_email, ci.created_at, ci.expires_at
		   FROM cve_ignores ci
		   JOIN components c ON c.id = ci.component_id
		  WHERE c.project_id = ? AND `+component.ActiveIgnorePredicate("ci.")+`
		  ORDER BY c.name, ci.cve_id, ci.id`, projectID, time.Now().UTC())
	return out, err
}

// handleGetProjectExceptions returns every active exception of one project:
// its non-revoked policy overrides (with the components that pull each
// package in) and the active CVE ignores of its components.
//
// GET /api/v1/projects/{id}/exceptions
func (s *Server) handleGetProjectExceptions(w http.ResponseWriter, r *http.Request) {
	projectID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid project id")
		return
	}
	p, err := s.projectSvc.GetByID(projectID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeError(w, http.StatusNotFound, "project not found")
			return
		}
		log.Error().Err(err).Int64("project_id", projectID).Msg("api: project lookup failed")
		writeError(w, http.StatusInternalServerError, "project lookup failed")
		return
	}

	overrides, err := s.queryProjectOverrides(r.Context(), projectID, false, true)
	if err != nil {
		log.Error().Err(err).Int64("project_id", projectID).Msg("api: list project overrides failed")
		writeError(w, http.StatusInternalServerError, "failed to list overrides")
		return
	}
	ignores, err := s.listProjectCVEIgnores(r.Context(), projectID)
	if err != nil {
		log.Error().Err(err).Int64("project_id", projectID).Msg("api: list project cve ignores failed")
		writeError(w, http.StatusInternalServerError, "failed to list cve ignores")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"project_id":    p.ID,
		"project_label": p.Label,
		"overrides":     overrides,
		"cve_ignores":   ignores,
	})
}
