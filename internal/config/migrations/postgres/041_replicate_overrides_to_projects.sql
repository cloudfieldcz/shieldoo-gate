-- 041_replicate_overrides_to_projects.sql (postgres)
-- Postgres twin of the SQLite migration; only BOOLEAN literals differ.
-- Policy overrides become strictly per project (epic #382, issue #385).
-- Before this release a project resolved overrides as:
--     own DENY  >  own ALLOW  >  global ALLOW
-- Global DENY rows and rows of *other* projects never applied. After it, only
-- the project's own rows apply. This migration makes every existing project
-- hold, as its own rows, the exceptions it used to receive from global rows,
-- and (Variant A, decided 2026-12-16) also the ALLOW rows of other projects.
--
-- What is copied (source -> one row per existing project):
--   * active (revoked = FALSE, not expired) ALLOW rows, global or from another
--     project. A project's own DENY still beats the copied ALLOW, exactly as
--     it beat the global ALLOW before.
--   * NOT copied: DENY rows. A global DENY was never consulted and another
--     project's DENY never applied, so copying either would newly block.
-- Copies keep created_by, created_at and expires_at of the source and append
-- the marker " (auto-added to this project by migration 041)" to reason.
-- When several sources share a tuple, the longest expiry window wins, then
-- the global row, then the newest.
--
-- All statements are idempotent: re-running changes nothing.

-- Step 1: migration 036 copied global 'manual release' rows into every project
-- under created_by='migration:036' and kept created_at. Its global source row
-- still exists (036 never revoked it), so the original author is recoverable
-- by matching the tuple and created_at. Rows without a matching source stay
-- as they are.
UPDATE policy_overrides
   SET created_by = (
           SELECT MAX(g.created_by) FROM policy_overrides g
            WHERE g.project_id IS NULL
              AND g.kind       = 'allow'
              AND g.reason     = 'manual release'
              AND g.ecosystem  = policy_overrides.ecosystem
              AND g.name       = policy_overrides.name
              AND g.version    = policy_overrides.version
              AND g.scope      = policy_overrides.scope
              AND g.created_at = policy_overrides.created_at),
       reason = 'manual release (auto-added to this project by migration 041)'
 WHERE created_by = 'migration:036'
   AND project_id IS NOT NULL
   AND EXISTS (
           SELECT 1 FROM policy_overrides g
            WHERE g.project_id IS NULL
              AND g.kind       = 'allow'
              AND g.reason     = 'manual release'
              AND g.ecosystem  = policy_overrides.ecosystem
              AND g.name       = policy_overrides.name
              AND g.version    = policy_overrides.version
              AND g.scope      = policy_overrides.scope
              AND g.created_at = policy_overrides.created_at);

-- Step 2: make room for a copy whose window is longer than the project's own
-- ALLOW row. Revoked rows keep their history; the reason suffix says why.
-- 2a: an expired but never revoked own ALLOW row still occupies the unique
-- partial index slot (WHERE revoked = FALSE) and would make the copy below hit
-- ON CONFLICT DO NOTHING, leaving the project without the exception it had.
UPDATE policy_overrides
   SET revoked = TRUE,
       revoked_at = CURRENT_TIMESTAMP,
       reason = reason || ' (revoked by migration 041: expired, replaced by copy)'
 WHERE project_id IS NOT NULL
   AND kind = 'allow'
   AND revoked = FALSE
   AND expires_at IS NOT NULL
   AND expires_at <= CURRENT_TIMESTAMP
   AND EXISTS (
           SELECT 1 FROM policy_overrides s
            WHERE s.kind      = 'allow'
              AND s.revoked   = FALSE
              AND (s.expires_at IS NULL OR s.expires_at > CURRENT_TIMESTAMP)
              AND (s.project_id IS NULL OR s.project_id <> policy_overrides.project_id)
              AND s.ecosystem = policy_overrides.ecosystem
              AND s.name      = policy_overrides.name
              AND s.version   = policy_overrides.version
              AND s.scope     = policy_overrides.scope);

-- 2b: an active own ALLOW row that expires before a source does. Before this
-- release the project fell back to the global ALLOW when its own row expired;
-- with globals revoked that fallback is gone. The own row is revoked (not
-- extended: its author chose that expiry) and step 3 copies the longest-lived
-- source in its place, so the effective allow window is preserved.
UPDATE policy_overrides
   SET revoked = TRUE,
       revoked_at = CURRENT_TIMESTAMP,
       reason = reason || ' (revoked by migration 041: expires before the copied override)'
 WHERE project_id IS NOT NULL
   AND kind = 'allow'
   AND revoked = FALSE
   AND expires_at IS NOT NULL
   AND expires_at > CURRENT_TIMESTAMP
   AND EXISTS (
           SELECT 1 FROM policy_overrides s
            WHERE s.kind      = 'allow'
              AND s.revoked   = FALSE
              AND (s.expires_at IS NULL OR s.expires_at > CURRENT_TIMESTAMP)
              AND (s.project_id IS NULL OR s.project_id <> policy_overrides.project_id)
              AND s.ecosystem = policy_overrides.ecosystem
              AND s.name      = policy_overrides.name
              AND s.version   = policy_overrides.version
              AND s.scope     = policy_overrides.scope
              AND (s.expires_at IS NULL OR s.expires_at > policy_overrides.expires_at));

-- Step 3: copy active ALLOW rows into every project that does not hold an
-- equal active ALLOW row yet.
INSERT INTO policy_overrides
    (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, expires_at, revoked)
SELECT
    s.ecosystem, s.name, s.version, s.scope,
    p.id,
    'allow',
    CASE WHEN s.reason LIKE '%(auto-added to this project by migration 041)'
         THEN s.reason
         ELSE s.reason || ' (auto-added to this project by migration 041)'
    END,
    s.created_by,
    s.created_at,
    s.expires_at,
    FALSE
FROM policy_overrides s
CROSS JOIN projects p
WHERE s.kind = 'allow'
  AND s.revoked = FALSE
  AND (s.expires_at IS NULL OR s.expires_at > CURRENT_TIMESTAMP)
  AND (s.project_id IS NULL OR s.project_id <> p.id)
  AND NOT EXISTS (
      SELECT 1 FROM policy_overrides t
       WHERE t.project_id = p.id
         AND t.ecosystem  = s.ecosystem
         AND t.name       = s.name
         AND t.version    = s.version
         AND t.scope      = s.scope
         AND t.kind       = 'allow'
         AND t.revoked    = FALSE)
  AND NOT EXISTS (
      -- a better source for the same (project, tuple): longest window first
      -- (no expiry, then latest expires_at), then global, then newest
      SELECT 1 FROM policy_overrides b
       WHERE b.id <> s.id
         AND b.kind = 'allow'
         AND b.revoked = FALSE
         AND (b.expires_at IS NULL OR b.expires_at > CURRENT_TIMESTAMP)
         AND (b.project_id IS NULL OR b.project_id <> p.id)
         AND b.ecosystem = s.ecosystem
         AND b.name      = s.name
         AND b.version   = s.version
         AND b.scope     = s.scope
         AND (   (b.expires_at IS NULL AND s.expires_at IS NOT NULL)
              OR (b.expires_at > s.expires_at)
              OR (    (b.expires_at = s.expires_at OR (b.expires_at IS NULL AND s.expires_at IS NULL))
                  AND (   (b.project_id IS NULL AND s.project_id IS NOT NULL)
                       OR (    (CASE WHEN b.project_id IS NULL THEN 1 ELSE 0 END)
                             = (CASE WHEN s.project_id IS NULL THEN 1 ELSE 0 END)
                           AND (   b.created_at > s.created_at
                                OR (b.created_at = s.created_at AND b.id > s.id)))))))
ON CONFLICT DO NOTHING;

-- Step 4: global rows no longer match anything. Revoke (never delete) every
-- remaining active global row, ALLOW and DENY, so the audit trail survives.
-- There is no revoked_by column; the reason suffix identifies this migration.
UPDATE policy_overrides
   SET revoked = TRUE,
       revoked_at = CURRENT_TIMESTAMP,
       reason = reason || ' (revoked by migration 041: overrides are per project now)'
 WHERE project_id IS NULL
   AND revoked = FALSE;
