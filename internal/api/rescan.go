package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/auth"
	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// detachedCtx returns a context with a sane timeout but unrelated to the request
// lifetime, suitable for "fire and forget" goroutines (the scan runner).
func (s *Server) detachedCtx() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	go func() {
		<-ctx.Done()
		cancel()
	}()
	return ctx
}

// handleManualRescan triggers an immediate rescan of a component using the latest stored SBOM.
func (s *Server) handleManualRescan(w http.ResponseWriter, r *http.Request) {
	if !s.VulnEnabled() {
		writeError(w, http.StatusServiceUnavailable, "vuln scan not enabled")
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	comp, err := s.vulnDeps.Component.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, component.ErrNotFound) {
			writeError(w, http.StatusNotFound, "component not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if comp.LastScanID == nil {
		writeError(w, http.StatusBadRequest, "no prior scan to rescan; upload an SBOM first")
		return
	}
	// A disabled project gets no scans (#417), like SBOM upload.
	var projectEnabled bool
	if err := s.db.QueryRowContext(r.Context(), `SELECT enabled FROM projects WHERE id = ?`, comp.ProjectID).Scan(&projectEnabled); err != nil {
		writeError(w, http.StatusInternalServerError, "project lookup failed")
		return
	}
	if !projectEnabled {
		writeError(w, http.StatusConflict, "project is disabled: re-enable the project before rescanning its components")
		return
	}
	user := auth.UserFromContext(r.Context())
	byEmail := ""
	if user != nil {
		byEmail = user.Email
	}
	// Replay re-verifies the SBOM's SHA-256 and creates the run only while
	// LastScanID is still the component's newest scan (#423). Between the Get
	// above and the insert an SBOM upload may have landed or a scan may be in
	// flight; replaying the old SBOM then would publish it over the newer scan.
	run, err := s.vulnDeps.ScanService.Replay(r.Context(), comp.ID, *comp.LastScanID, component.TriggerManual, byEmail)
	if errors.Is(err, component.ErrReplaySuperseded) {
		writeError(w, http.StatusConflict,
			"a scan of this component is in progress or a newer SBOM was scanned since its last scan; retry once it has finished")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.vulnDeps.Audit != nil {
		cid := comp.ID
		rid := run.ID
		_ = s.vulnDeps.Audit.WriteVulnEvent(r.Context(), model.AuditEntry{
			EventType:   model.EventRescanTriggered,
			ComponentID: &cid,
			ScanRunID:   &rid,
			UserEmail:   byEmail,
		})
	}
	s.runScanInBackground(run.ID)
	writeJSON(w, http.StatusAccepted, map[string]any{"scan_run_id": run.ID})
}
