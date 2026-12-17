-- Per-project, per-package policy overrides. See sqlite migration 026 for design notes.
ALTER TABLE policy_overrides ADD COLUMN IF NOT EXISTS project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE;
ALTER TABLE policy_overrides ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'allow' CHECK (kind IN ('allow', 'deny'));

-- NOTE: superseded. Data migration 045_override_unique_index_canonical_name
-- rebuilds this index with a case-insensitive NuGet name expression; the
-- canonical definition is overrideUniqueActiveIndexSQL in
-- internal/config/data_migrations.go (comment only, this file stays as applied).
DROP INDEX IF EXISTS idx_policy_overrides_unique_active;
CREATE UNIQUE INDEX IF NOT EXISTS idx_policy_overrides_unique_active
    ON policy_overrides(ecosystem, name, version, scope, COALESCE(project_id, 0), kind)
    WHERE revoked = FALSE;

CREATE INDEX IF NOT EXISTS idx_policy_overrides_project_lookup
    ON policy_overrides(project_id, ecosystem, name, version, revoked);
