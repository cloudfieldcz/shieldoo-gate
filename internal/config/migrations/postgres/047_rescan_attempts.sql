-- Migration 047_rescan_attempts
-- See sqlite/047 for rationale.
ALTER TABLE artifact_status ADD COLUMN IF NOT EXISTS rescan_attempts INTEGER NOT NULL DEFAULT 0;
