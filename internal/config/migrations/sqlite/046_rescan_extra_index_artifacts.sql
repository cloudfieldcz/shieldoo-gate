-- Migration 046_rescan_extra_index_artifacts
-- Artifacts from an extra upstream index carry a namespaced ecosystem
-- (<ecosystem>__<index>, ADR-017). They are now scanned with the full scanner
-- set of their base ecosystem. This migration re-queues cached extra-index
-- artifacts that have no scan result for scanning:
--   * CLEAN, SUSPICIOUS and soft-QUARANTINED rows with a namespaced ecosystem
--     and no scan result other than the adapter's 'extra-licenses' row become
--     PENDING_SCAN with the scan-pending reason (model.ScanUnavailableReason).
--     The serve gate treats that like a scanner outage: blocked unless the
--     project holds an ALLOW override, until the rescan has a verdict.
--   * Hard quarantines and rows already pending are not changed.
--   * Each queued row gets one RESCAN_QUEUED audit row (insert only).
--   * tag_digest_history rows keyed on the base ecosystem (npm, nuget) for a
--     name@version that also exists under a namespaced ecosystem are dropped:
--     the history is now keyed on the namespaced ecosystem, and those rows
--     may mix digests of the public and the extra-index package. The next
--     cache hit records a fresh first digest.
-- A second run changes nothing.
-- SQLite runs the statements in one explicit transaction; PostgreSQL runs a
-- multi-statement simple query as one implicit transaction.
BEGIN;

INSERT INTO audit_log (ts, event_type, artifact_id, reason)
SELECT CURRENT_TIMESTAMP, 'RESCAN_QUEUED', s.artifact_id,
       'rescan queued by migration 046_rescan_extra_index_artifacts: extra-index artifact without scan results'
  FROM artifact_status s
  JOIN artifacts a ON a.id = s.artifact_id
 WHERE (s.status IN ('CLEAN', 'SUSPICIOUS')
        OR (s.status = 'QUARANTINED'
            AND SUBSTR(s.quarantine_reason, 1, 17) = 'soft quarantine: '))
   AND a.ecosystem LIKE '%!_!_%' ESCAPE '!'
   AND NOT EXISTS (SELECT 1 FROM scan_results sr
                    WHERE sr.artifact_id = s.artifact_id
                      AND sr.scanner_name <> 'extra-licenses');

UPDATE artifact_status
   SET status = 'PENDING_SCAN',
       quarantine_reason = 'scan pending: required scanner unavailable',
       quarantined_at = NULL,
       rescan_due_at = CURRENT_TIMESTAMP
 WHERE (status IN ('CLEAN', 'SUSPICIOUS')
        OR (status = 'QUARANTINED'
            AND SUBSTR(quarantine_reason, 1, 17) = 'soft quarantine: '))
   AND EXISTS (SELECT 1 FROM artifacts a
                WHERE a.id = artifact_status.artifact_id
                  AND a.ecosystem LIKE '%!_!_%' ESCAPE '!')
   AND NOT EXISTS (SELECT 1 FROM scan_results sr
                    WHERE sr.artifact_id = artifact_status.artifact_id
                      AND sr.scanner_name <> 'extra-licenses');

DELETE FROM tag_digest_history
 WHERE ecosystem IN ('npm', 'nuget')
   AND EXISTS (SELECT 1 FROM artifacts a
                WHERE a.ecosystem LIKE tag_digest_history.ecosystem || '!_!_%' ESCAPE '!'
                  AND a.name = tag_digest_history.name
                  AND a.version = tag_digest_history.tag_or_version);

COMMIT;
