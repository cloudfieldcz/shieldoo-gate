-- Migration 047_rescan_attempts
-- Count of consecutive failed rescan attempts of a PENDING_SCAN row. The
-- rescan scheduler doubles the retry delay per failure (capped at
-- rescan.interval) and writes SCAN_UNAVAILABLE only on the first failure.
-- A successful rescan, a manual rescan and a fresh fetch reset it to 0.
--
-- SQLite has no ADD COLUMN IF NOT EXISTS, so the table is rebuilt (pattern of
-- 007 / 039) to stay idempotent under TestInitDB_Idempotent. A dangling
-- last_scan_id is copied as NULL so the foreign key check cannot fail.
BEGIN;

CREATE TABLE IF NOT EXISTS artifact_status_v47 (
    artifact_id       TEXT PRIMARY KEY REFERENCES artifacts(id),
    status            TEXT NOT NULL,
    quarantine_reason TEXT,
    quarantined_at    DATETIME,
    released_at       DATETIME,
    rescan_due_at     DATETIME,
    last_scan_id      INTEGER REFERENCES scan_results(id),
    rescan_attempts   INTEGER NOT NULL DEFAULT 0
);

INSERT OR REPLACE INTO artifact_status_v47
    (artifact_id, status, quarantine_reason, quarantined_at, released_at, rescan_due_at, last_scan_id)
SELECT s.artifact_id, s.status, s.quarantine_reason, s.quarantined_at, s.released_at, s.rescan_due_at,
       CASE WHEN EXISTS (SELECT 1 FROM scan_results r WHERE r.id = s.last_scan_id) THEN s.last_scan_id END
FROM artifact_status s;

DROP TABLE IF EXISTS artifact_status;
ALTER TABLE artifact_status_v47 RENAME TO artifact_status;

CREATE INDEX IF NOT EXISTS idx_artifact_status_rescan ON artifact_status(status, rescan_due_at);
CREATE INDEX IF NOT EXISTS idx_artifact_status_status ON artifact_status(status);

COMMIT;
