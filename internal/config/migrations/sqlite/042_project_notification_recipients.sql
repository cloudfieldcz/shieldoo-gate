-- Per-project e-mail recipients for new-CRITICAL vulnerability notifications (issue #393).
-- One row per (project, address). Addresses are validated and lower-cased by the API.
CREATE TABLE IF NOT EXISTS project_notification_recipients (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER  NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    email       TEXT     NOT NULL,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by  TEXT     NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_project_notification_recipients_unique
    ON project_notification_recipients(project_id, email);

-- Idempotency marker for the notifier: one row per scan run whose new CRITICAL findings
-- have been handled (mailed, or skipped because the project had no recipients). A
-- restart or a re-run of the cycle skips runs that have a row here. A separate table
-- rather than a scan_runs column: SQLite has no ADD COLUMN IF NOT EXISTS, and rebuilding
-- scan_runs would cascade-delete scan_findings.
CREATE TABLE IF NOT EXISTS scan_run_notifications (
    scan_run_id  INTEGER  PRIMARY KEY REFERENCES scan_runs(id) ON DELETE CASCADE,
    handled_at   DATETIME NOT NULL
);

-- Runs that existed before this migration are history, not news: mark them handled so
-- the first cycle after an upgrade does not mail old findings.
INSERT OR IGNORE INTO scan_run_notifications (scan_run_id, handled_at)
    SELECT id, CURRENT_TIMESTAMP FROM scan_runs WHERE new_critical_count > 0;
