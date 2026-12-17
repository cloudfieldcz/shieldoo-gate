package model

import "time"

type EventType string

const (
	EventServed          EventType = "SERVED"
	EventBlocked         EventType = "BLOCKED"
	EventQuarantined     EventType = "QUARANTINED"
	EventScanUnavailable EventType = "SCAN_UNAVAILABLE"
	EventReleased        EventType = "RELEASED"
	EventScanned         EventType = "SCANNED"
	EventOverrideCreated EventType = "OVERRIDE_CREATED"
	EventOverrideRevoked EventType = "OVERRIDE_REVOKED"
	// EventOverrideRenamed records a data migration rewriting an override's
	// package name in place (migration 048: legacy scoped npm names).
	EventOverrideRenamed    EventType = "OVERRIDE_RENAMED"
	EventTagMutated         EventType = "TAG_MUTATED"
	EventRescanQueued       EventType = "RESCAN_QUEUED"
	EventAllowedWithWarning EventType = "ALLOWED_WITH_WARNING"
	EventIntegrityViolation EventType = "INTEGRITY_VIOLATION"
	EventArtifactDeleted    EventType = "ARTIFACT_DELETED"
	// EventServedUnderOverride records a soft-quarantined artifact served to a
	// project through its ALLOW override (ADR-023).
	EventServedUnderOverride EventType = "SERVED_UNDER_OVERRIDE"
	// EventArtifactIDMigrated records a data migration that rewrote an
	// artifact id (or the name of an override that keys on it); the row's
	// artifact_id is the new id, metadata_json holds the old one (#414).
	EventArtifactIDMigrated EventType = "ARTIFACT_ID_MIGRATED"
)

type AuditEntry struct {
	ID           int64     `db:"id" json:"id"`
	Timestamp    time.Time `db:"ts" json:"ts"`
	EventType    EventType `db:"event_type" json:"event_type"`
	ArtifactID   string    `db:"artifact_id" json:"artifact_id,omitempty"`
	ClientIP     string    `db:"client_ip" json:"client_ip,omitempty"`
	UserAgent    string    `db:"user_agent" json:"user_agent,omitempty"`
	Reason       string    `db:"reason" json:"reason,omitempty"`
	MetadataJSON string    `db:"metadata_json" json:"metadata_json,omitempty"`
	UserEmail    string    `db:"user_email" json:"user_email,omitempty"`
	ProjectID    *int64    `db:"project_id" json:"project_id,omitempty"`
	// Vuln-scan lifecycle FK-shaped columns (migration 035). Nullable; not enforced as FKs
	// because audit_log is append-only forensic evidence (CLAUDE.md security invariant #5).
	ComponentID *int64 `db:"component_id" json:"component_id,omitempty"`
	ScanRunID   *int64 `db:"scan_run_id"  json:"scan_run_id,omitempty"`
	IgnoreID    *int64 `db:"ignore_id"    json:"ignore_id,omitempty"`
	APIKeyID    *int64 `db:"api_key_id"   json:"api_key_id,omitempty"`
}

// License policy + project-related event types (v1.2).
const (
	EventLicenseBlocked      EventType = "LICENSE_BLOCKED"
	EventLicenseWarned       EventType = "LICENSE_WARNED"
	EventLicenseCheckSkipped EventType = "LICENSE_CHECK_SKIPPED"
	EventProjectNotFound     EventType = "PROJECT_NOT_FOUND"
	// EventProjectDisabled records a proxy request refused because its
	// project label names a disabled project (#417).
	EventProjectDisabled EventType = "PROJECT_DISABLED"
	EventSBOMGenerated   EventType = "SBOM_GENERATED"

	// EventScannerVerdictDowngraded records when version-diff downgrades a scanner
	// verdict (MALICIOUS → SUSPICIOUS, or SUSPICIOUS → CLEAN below MinConfidence).
	// MetadataJSON has shape: {"scanner":"version-diff","original_verdict":"MALICIOUS",
	// "downgraded_verdict":"SUSPICIOUS","ai_confidence":0.92,"reason":"asymmetric-diff-downgrade"}
	EventScannerVerdictDowngraded EventType = "SCANNER_VERDICT_DOWNGRADED"
)

// Vulnerability scan event types (action events written unconditionally to audit_log).
const (
	EventSBOMUploaded           EventType = "sbom_uploaded"
	EventScanRunFailed          EventType = "scan_run_failed"
	EventRescanTriggered        EventType = "rescan_triggered"
	EventIgnoreCreated          EventType = "ignore_created"
	EventIgnoreRevoked          EventType = "ignore_revoked"
	EventIgnoreExpired          EventType = "ignore_expired"
	EventAIDraftCalled          EventType = "ai_draft_called"
	EventAIDraftAccepted        EventType = "ai_draft_accepted"
	EventAnomalyAcknowledged    EventType = "anomaly_acknowledged"
	EventAPIKeyScopeChanged     EventType = "api_key_scope_changed"
	EventSuperTokenUsed         EventType = "super_token_used"
	EventRepoURLChanged         EventType = "repo_url_changed"
	EventSBOMIntegrityViolation EventType = "sbom_integrity_violation"

	// EventAPIKeyRenamed records an API key edit that changed only the name; an edit
	// that touches scopes is recorded as EventAPIKeyScopeChanged. Both events share
	// the MetadataJSON shape: {"api_key_id":12,"owner_email":"a@b","old_name":"ci",
	// "new_name":"ci-main","old_scopes":["proxy:fetch"],"new_scopes":["proxy:fetch"],
	// "added":[],"removed":[]}. The token and its hash are never included.
	EventAPIKeyRenamed EventType = "api_key_renamed"

	// EventAPIKeyRegenerated records that an API key got a new secret and the old one
	// stopped working. MetadataJSON shape: {"api_key_id":12,"owner_email":"a@b",
	// "name":"ci","scopes":["proxy:fetch"],"self":false}; self is true when the caller
	// authenticated with the regenerated key itself. Neither the tokens nor their hashes
	// are ever included.
	EventAPIKeyRegenerated EventType = "api_key_regenerated"

	// EventScanRunReaped records the stale-run reaper ageing out a scan_runs row left
	// 'pending' or 'running' past the configured threshold — in practice a process that
	// died mid-scan. Deliberately NOT scan_run_failed: reaping is janitorial cleanup,
	// and an operator whose pipeline pages on scan_run_failed must not be paged by it.
	// MetadataJSON shape: {"stuck_status":"running","age":"2160h0m0s"}
	EventScanRunReaped EventType = "scan_run_reaped"

	// EventVulnNotificationSent records one per-project e-mail about new CRITICAL findings
	// from a scheduled rescan. Recipient addresses are deliberately not stored.
	// MetadataJSON shape: {"recipient_count":2,"finding_count":3,"scan_run_ids":[41,42],
	// "component_ids":[3,4]}
	EventVulnNotificationSent EventType = "vuln_notification_sent"

	// EventNotificationRecipientsChanged records an edit of a project's notification
	// recipient list. MetadataJSON shape: {"added":1,"removed":0,"total":3}
	EventNotificationRecipientsChanged EventType = "notification_recipients_changed"
)

// Vulnerability scan alert event types (consumed by the alerter; opt-in via Settings → Alerting).
const (
	EventScanNewCritical   EventType = "scan.new_critical"
	EventScanNewHigh       EventType = "scan.new_high"
	EventScanAnomaly       EventType = "scan.anomaly_detected"
	EventScanIgnoreExpired EventType = "ignore.expired"
)
