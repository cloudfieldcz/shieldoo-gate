-- Migration 046_rescan_extra_index_artifacts
-- Artifacts from an extra upstream index carry a namespaced ecosystem
-- (<ecosystem>__<index>, ADR-017). Before this release the scan engine
-- selected scanners on the exact ecosystem string, so these artifacts were
-- cached without scanner results. The engine now selects scanners on the base
-- ecosystem. This migration queues every such artifact that has no scanner
-- result for a rescan, and keeps it blocked until the rescan completes: the
-- status becomes PENDING_SCAN with the scan-pending reason
-- (model.ScanUnavailableReason), which the serve gate refuses unless the
-- project holds an ALLOW override. The 'extra-licenses' row is
-- adapter-injected license metadata, not a scan.
-- Only CLEAN and SUSPICIOUS rows change. Quarantined rows (hard or soft) and
-- rows already pending are left alone. A second run changes nothing: queued
-- rows are no longer CLEAN or SUSPICIOUS.

INSERT INTO audit_log (ts, event_type, artifact_id, reason)
SELECT CURRENT_TIMESTAMP, 'RESCAN_QUEUED', s.artifact_id,
       'rescan queued by migration 046_rescan_extra_index_artifacts: extra-index artifact without scanner results'
  FROM artifact_status s
  JOIN artifacts a ON a.id = s.artifact_id
 WHERE s.status IN ('CLEAN', 'SUSPICIOUS')
   AND a.ecosystem LIKE '%!_!_%' ESCAPE '!'
   AND NOT EXISTS (SELECT 1 FROM scan_results sr
                    WHERE sr.artifact_id = s.artifact_id
                      AND sr.scanner_name <> 'extra-licenses');

UPDATE artifact_status
   SET status = 'PENDING_SCAN',
       quarantine_reason = 'scan pending: required scanner unavailable',
       quarantined_at = NULL,
       rescan_due_at = CURRENT_TIMESTAMP
 WHERE status IN ('CLEAN', 'SUSPICIOUS')
   AND EXISTS (SELECT 1 FROM artifacts a
                WHERE a.id = artifact_status.artifact_id
                  AND a.ecosystem LIKE '%!_!_%' ESCAPE '!')
   AND NOT EXISTS (SELECT 1 FROM scan_results sr
                    WHERE sr.artifact_id = artifact_status.artifact_id
                      AND sr.scanner_name <> 'extra-licenses');
