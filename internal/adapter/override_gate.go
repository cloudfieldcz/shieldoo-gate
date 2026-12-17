package adapter

import (
	"context"
	"encoding/json"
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
//     project's own license policy and overrides; without stored license
//     metadata it blocks unless the project holds an ALLOW override.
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
			// EvaluateLicensesOnly uses the requesting project's license
			// policy. Without stored license metadata the project's policy
			// cannot have evaluated the licenses the global policy blocked,
			// so the quarantine keeps blocking (fail closed).
			r := eng.EvaluateLicensesOnly(ctx, artifactID)
			return r.Action == policy.ActionBlock || r.LicenseMetadataMissing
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
// that was unavailable (PENDING_SCAN with model.ScanUnavailableReason). The
// row still blocks in QuarantineBlocks unless the project holds an ALLOW
// override.
func IsScanPending(status *model.ArtifactStatus) bool {
	return status != nil && status.Status == model.StatusPendingScan && status.QuarantineReason == model.ScanUnavailableReason
}

// Audit reasons for a cache-hit refusal by QuarantineBlocks.
const (
	CachedRefusalQuarantined = "quarantined (cached)"
	CachedRefusalScanPending = "scan pending (cached)"
	// UncachedRefusalHardQuarantine is the BLOCKED audit reason of a
	// cache-miss refusal by RefuseHardQuarantine.
	UncachedRefusalHardQuarantine = "hard quarantine (cache miss)"
)

// CachedRefusalReason returns the BLOCKED audit reason for a cache-hit
// refusal; pending is the result of WriteQuarantineRefusal or
// ScanPendingRefusal.
func CachedRefusalReason(pending bool) string {
	if pending {
		return CachedRefusalScanPending
	}
	return CachedRefusalQuarantined
}

// ScanPendingRefusal reports whether a request that QuarantineBlocks refused
// is refused only because a required scanner is unavailable, so it is
// answered with 503 + Retry-After rather than a block status. All of:
//   - the row is scan pending (IsScanPending);
//   - policy.on_scan_error is quarantine — the mode whose fresh-pull answer
//     to an outage is 503; under block the fresh pull answers 403, and the
//     cache hit agrees;
//   - the project holds no DENY override: a DENY is a block, whatever the
//     scan state.
func ScanPendingRefusal(ctx context.Context, eng *policy.Engine, artifactID string, status *model.ArtifactStatus) bool {
	if !IsScanPending(status) {
		return false
	}
	if eng == nil {
		return true
	}
	if eng.OnScanError() != policy.ScanErrorModeQuarantine {
		return false
	}
	if hit, ok := eng.LookupOverrideForArtifact(ctx, artifactID); ok && hit.Kind == policy.OverrideKindDeny {
		return false
	}
	return true
}

// WriteScanPending writes 503 + Retry-After (policy.retry_after, jittered)
// for a scan-pending refusal.
func WriteScanPending(w http.ResponseWriter, eng *policy.Engine, artifactID string) {
	var retryAfter time.Duration
	if eng != nil {
		retryAfter = eng.RetryAfter()
	}
	WriteRetryLater(w, artifactID, model.ScanUnavailableReason, retryAfter)
}

// WriteQuarantineRefusal answers a request that QuarantineBlocks refused:
// 503 + Retry-After when ScanPendingRefusal holds, so clients can tell a
// transient scanner outage from a block and retry; 403 otherwise. Both
// refuse: the status code never turns a block into a serve. It returns
// whether the refusal was scan pending (for CachedRefusalReason).
func WriteQuarantineRefusal(ctx context.Context, w http.ResponseWriter, eng *policy.Engine, artifactID string, status *model.ArtifactStatus) bool {
	if ScanPendingRefusal(ctx, eng, artifactID, status) {
		WriteScanPending(w, eng, artifactID)
		return true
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
	return false
}

// RefuseCachedHit answers a cache hit that QuarantineBlocks refused (403, or
// 503 + Retry-After for a scan-pending refusal, see WriteQuarantineRefusal)
// and writes the BLOCKED audit row with CachedRefusalReason.
func RefuseCachedHit(w http.ResponseWriter, r *http.Request, db *config.GateDB, eng *policy.Engine, artifactID string, status *model.ArtifactStatus) {
	pending := WriteQuarantineRefusal(r.Context(), w, eng, artifactID, status)
	_ = WriteAuditLogCtx(r.Context(), db, model.AuditEntry{
		EventType:  model.EventBlocked,
		ArtifactID: artifactID,
		ClientIP:   r.RemoteAddr,
		UserAgent:  r.UserAgent(),
		Reason:     CachedRefusalReason(pending),
	})
}

// RefuseHardQuarantine writes 403 plus a BLOCKED audit row
// (UncachedRefusalHardQuarantine) and returns true when artifactID is under a
// hard quarantine; it writes 503 and returns true on a status read error.
// Cache-miss paths call it after the artifact lock and before the upstream
// download, so a project override never serves a hard-quarantined artifact.
func RefuseHardQuarantine(w http.ResponseWriter, r *http.Request, db *config.GateDB, artifactID string) bool {
	return refuseHardQuarantine(w, r, db, artifactID, artifactID, UncachedRefusalHardQuarantine)
}

// GAVRefusalHardQuarantine is the BLOCKED audit reason of a Maven file
// refused because its GAV row carries a hard quarantine.
const GAVRefusalHardQuarantine = "hard quarantine (GAV)"

// RefuseGAVHardQuarantine is RefuseHardQuarantine for a Maven file whose GAV
// row (gavID) carries the quarantine: the BLOCKED audit row names the
// requested file (fileID) with reason GAVRefusalHardQuarantine, so filtering
// the audit log by the file id finds it. It runs on cache hits and misses.
func RefuseGAVHardQuarantine(w http.ResponseWriter, r *http.Request, db *config.GateDB, gavID, fileID string) bool {
	return refuseHardQuarantine(w, r, db, gavID, fileID, GAVRefusalHardQuarantine)
}

func refuseHardQuarantine(w http.ResponseWriter, r *http.Request, db *config.GateDB, statusID, auditID, auditReason string) bool {
	status, err := GetArtifactStatus(db, statusID)
	if err != nil {
		log.Error().Err(err).Str("artifact", statusID).Msg("failed to check artifact status, refusing to serve")
		http.Error(w, "internal error checking artifact status", http.StatusServiceUnavailable)
		return true
	}
	if status == nil || status.Status != model.StatusQuarantined || !model.IsHardQuarantine(status.QuarantineReason) {
		return false
	}
	WriteJSONError(w, http.StatusForbidden, ErrorResponse{
		Error:    "quarantined",
		Artifact: statusID,
		Reason:   status.QuarantineReason,
	})
	entry := model.AuditEntry{
		EventType:  model.EventBlocked,
		ArtifactID: auditID,
		ClientIP:   r.RemoteAddr,
		UserAgent:  r.UserAgent(),
		Reason:     auditReason,
	}
	if auditID != statusID {
		if b, err := json.Marshal(map[string]string{"quarantined_artifact_id": statusID}); err == nil {
			entry.MetadataJSON = string(b)
		}
	}
	_ = WriteAuditLogCtx(r.Context(), db, entry)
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
