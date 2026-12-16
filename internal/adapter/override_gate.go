package adapter

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
)

// QuarantineBlocks reports whether status blocks the current request
// (ADR-023). It must run on every serve path that reads artifact_status.
//   - A hard quarantine blocks every project.
//   - A soft license quarantine is re-evaluated against the requesting
//     project's own license policy and overrides.
//   - Any other soft quarantine, and a PENDING_SCAN row written because a
//     required scanner was unavailable, blocks unless the project holds an
//     active ALLOW override (a DENY override wins).
//
// Serving through an override writes a SERVED_UNDER_OVERRIDE audit row, at
// most once per (artifact, project, override) and
// ServedUnderOverrideAuditInterval.
func QuarantineBlocks(ctx context.Context, db *config.GateDB, eng *policy.Engine, artifactID string, status *model.ArtifactStatus) bool {
	if status == nil {
		return false
	}
	reason := status.QuarantineReason
	switch status.Status {
	case model.StatusQuarantined:
	case model.StatusPendingScan:
		// A rescan of a clean artifact keeps serving it; a rescan of a
		// quarantine or a scanner outage keeps the row blocked.
		if reason == "" {
			return false
		}
	default:
		return false
	}
	overridable := reason == model.ScanUnavailableReason || !model.IsHardQuarantine(reason)
	if eng == nil || !overridable {
		return true
	}
	hit, ok := eng.LookupOverrideForArtifact(ctx, artifactID)
	if ok && hit.Kind == policy.OverrideKindDeny {
		return true
	}
	if !ok {
		if model.IsLicenseQuarantine(reason) {
			// EvaluateLicensesOnly uses the requesting project's license policy.
			return eng.EvaluateLicensesOnly(ctx, artifactID).Action == policy.ActionBlock
		}
		return true
	}
	if db == nil {
		return false
	}
	// Debounced: at most one row per (artifact, project, override) and
	// ServedUnderOverrideAuditInterval, since cache hits are hot.
	key := auditKey{artifactID: artifactID, overrideID: hit.ID}
	if p := project.FromContext(ctx); p != nil {
		key.projectID = p.ID
	}
	if !servedOverrideAudit.allow(key) {
		return false
	}
	log.Info().Str("artifact", artifactID).Int64("override_id", hit.ID).
		Msg("quarantine accepted by project override")
	if err := WriteAuditLogCtx(ctx, db, model.AuditEntry{
		EventType:  model.EventServedUnderOverride,
		ArtifactID: artifactID,
		Reason:     fmt.Sprintf("override_id=%d; base %s: %s", hit.ID, status.Status, status.QuarantineReason),
	}); err != nil {
		servedOverrideAudit.forget(key)
	}
	return false
}

// IsScanPending reports whether status only waits for a required scanner
// that was unavailable: a transient state, not a block. The row still blocks
// (QuarantineBlocks); it is answered with 503 + Retry-After instead of a
// block status.
func IsScanPending(status *model.ArtifactStatus) bool {
	return status != nil && status.Status == model.StatusPendingScan && status.QuarantineReason == model.ScanUnavailableReason
}

// WriteQuarantineRefusal answers a request that QuarantineBlocks refused. A
// row that only waits for a required scanner (PENDING_SCAN with
// model.ScanUnavailableReason) gets 503 + Retry-After, so clients can tell a
// transient scanner outage from a block and retry; every other refusal is
// 403. Both refuse: the status code never turns a block into a serve.
func WriteQuarantineRefusal(w http.ResponseWriter, eng *policy.Engine, artifactID string, status *model.ArtifactStatus) {
	if IsScanPending(status) {
		var retryAfter time.Duration
		if eng != nil {
			retryAfter = eng.RetryAfter()
		}
		WriteRetryLater(w, artifactID, status.QuarantineReason, retryAfter)
		return
	}
	reason := ""
	if status != nil {
		reason = status.QuarantineReason
	}
	WriteJSONError(w, http.StatusForbidden, ErrorResponse{
		Error:    "quarantined",
		Artifact: artifactID,
		Reason:   reason,
	})
}

// RefuseHardQuarantine writes 403 and returns true when artifactID is under a
// hard quarantine; it writes 503 and returns true on a status read error.
// Cache-miss paths call it after the artifact lock and before the upstream
// download, so a project override never serves a hard-quarantined artifact.
func RefuseHardQuarantine(w http.ResponseWriter, db *config.GateDB, artifactID string) bool {
	status, err := GetArtifactStatus(db, artifactID)
	if err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Msg("failed to check artifact status, refusing to serve")
		http.Error(w, "internal error checking artifact status", http.StatusServiceUnavailable)
		return true
	}
	if status == nil || status.Status != model.StatusQuarantined || !model.IsHardQuarantine(status.QuarantineReason) {
		return false
	}
	WriteJSONError(w, http.StatusForbidden, ErrorResponse{
		Error:    "quarantined",
		Artifact: artifactID,
		Reason:   status.QuarantineReason,
	})
	return true
}

// AuditServedUnderOverride writes a SERVED_UNDER_OVERRIDE audit row when a
// fresh pipeline serves an artifact through a project ALLOW override although
// the shared verdict is not allow.
func AuditServedUnderOverride(ctx context.Context, db *config.GateDB, artifactID string, r policy.PolicyResult) {
	if r.OverrideKind != policy.OverrideKindAllow {
		return
	}
	base, reason := r.SharedAction()
	if base == policy.ActionAllow || base == policy.ActionAllowWithWarning {
		return
	}
	_ = WriteAuditLogCtx(ctx, db, model.AuditEntry{
		EventType:  model.EventServedUnderOverride,
		ArtifactID: artifactID,
		Reason:     fmt.Sprintf("override_id=%d; base %s: %s", r.OverrideID, base, reason),
	})
}

// SharedStatus maps a policy result to the project-independent
// artifact_status values from the shared verdict (ADR-023). A missing
// required verdict maps to PENDING_SCAN, not to a quarantine; the rescan
// scheduler picks the row up. The engine already marks the reason soft or
// hard.
func SharedStatus(r policy.PolicyResult, now time.Time) (model.Status, string, *time.Time) {
	action, reason := r.SharedAction()
	switch action {
	case policy.ActionAllow, policy.ActionAllowWithWarning:
		return model.StatusClean, "", nil
	case policy.ActionRetryLater:
		return model.StatusPendingScan, model.ScanUnavailableReason, nil
	}
	return model.StatusQuarantined, reason, &now
}
