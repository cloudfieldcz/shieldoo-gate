-- Migration 044_mark_soft_quarantines
-- ADR-023: a quarantine is soft only when quarantine_reason starts with
-- 'soft quarantine: '. Every other reason is hard. Rows written before ADR-023
-- carry no marker, so this migration marks the legacy soft sources:
-- scanner verdicts, license policy, typosquat and scanner outages.
-- It does not touch hard sources: integrity violation, tag mutability,
-- sandbox, manual quarantine (legacy rows have an empty or NULL reason),
-- threat feed and hash verifier (identified by their MALICIOUS scan result).
-- Every statement skips rows that already carry the marker, so a re-run
-- changes nothing.

-- 1. License re-evaluator rows ('license policy: ...') without a scanner flag.
UPDATE artifact_status
   SET quarantine_reason = 'soft quarantine: ' || quarantine_reason
 WHERE status = 'QUARANTINED'
   AND quarantine_reason LIKE 'license policy:%'
   AND NOT EXISTS (SELECT 1 FROM scan_results sr
                    WHERE sr.artifact_id = artifact_status.artifact_id
                      AND sr.verdict IN ('MALICIOUS', 'SUSPICIOUS'));

-- 2. License blocks from the fresh-scan path without a scanner flag.
UPDATE artifact_status
   SET quarantine_reason = 'soft quarantine: license policy: ' || quarantine_reason
 WHERE status = 'QUARANTINED'
   AND (quarantine_reason LIKE 'license %'
        OR quarantine_reason LIKE 'license:%'
        OR quarantine_reason LIKE 'unknown license %')
   AND quarantine_reason NOT LIKE 'license policy:%'
   AND NOT EXISTS (SELECT 1 FROM scan_results sr
                    WHERE sr.artifact_id = artifact_status.artifact_id
                      AND sr.verdict IN ('MALICIOUS', 'SUSPICIOUS'));

-- 3. Re-evaluator license rows with a scanner flag: soft, but not a license
--    quarantine, so only a project ALLOW override lifts them.
UPDATE artifact_status
   SET quarantine_reason = 'soft quarantine: legacy ' || quarantine_reason
 WHERE status = 'QUARANTINED'
   AND quarantine_reason LIKE 'license policy:%'
   AND NOT EXISTS (SELECT 1 FROM scan_results sr
                    WHERE sr.artifact_id = artifact_status.artifact_id
                      AND sr.scanner_name IN ('builtin-threat-feed', 'hash-verifier')
                      AND sr.verdict = 'MALICIOUS');

-- 4. Every other legacy policy verdict.
UPDATE artifact_status
   SET quarantine_reason = 'soft quarantine: ' || quarantine_reason
 WHERE status = 'QUARANTINED'
   AND quarantine_reason IS NOT NULL
   AND TRIM(quarantine_reason) <> ''
   AND quarantine_reason NOT LIKE 'soft quarantine: %'
   AND quarantine_reason NOT LIKE 'INTEGRITY VIOLATION%'
   AND quarantine_reason NOT LIKE 'tag mutability detected%'
   AND quarantine_reason NOT LIKE 'sandbox behavioral analysis%'
   AND quarantine_reason NOT LIKE 'manual quarantine%'
   AND quarantine_reason NOT LIKE 'threat feed:%'
   AND NOT EXISTS (SELECT 1 FROM scan_results sr
                    WHERE sr.artifact_id = artifact_status.artifact_id
                      AND sr.scanner_name IN ('builtin-threat-feed', 'hash-verifier')
                      AND sr.verdict = 'MALICIOUS');
