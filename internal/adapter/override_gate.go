package adapter

import (
	"context"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
)

// QuarantineBlocks reports whether status blocks the current request
// (ADR-023). It returns false when status is not QUARANTINED. A QUARANTINED
// status blocks unless the quarantine is soft (a policy verdict, see
// model.IsHardQuarantine) and the request's project holds an active ALLOW
// override for the artifact. A project DENY override wins over ALLOW.
func QuarantineBlocks(ctx context.Context, eng *policy.Engine, artifactID string, status *model.ArtifactStatus) bool {
	if status == nil || status.Status != model.StatusQuarantined {
		return false
	}
	if eng == nil || model.IsHardQuarantine(status.QuarantineReason) {
		return true
	}
	hit, ok := eng.LookupOverrideForArtifact(ctx, artifactID)
	if !ok || hit.Kind != policy.OverrideKindAllow {
		return true
	}
	log.Info().Str("artifact", artifactID).Int64("override_id", hit.ID).
		Msg("quarantine accepted by project override")
	return false
}

// SharedStatus maps a policy result to the project-independent
// artifact_status values. It uses the base verdict when a project override
// decided the result, so one project's override never changes what other
// projects see (ADR-023). Every non-allow base action maps to QUARANTINED.
func SharedStatus(r policy.PolicyResult, now time.Time) (model.Status, string, *time.Time) {
	action, reason := r.SharedAction()
	switch action {
	case policy.ActionAllow, policy.ActionAllowWithWarning:
		return model.StatusClean, "", nil
	}
	return model.StatusQuarantined, reason, &now
}
