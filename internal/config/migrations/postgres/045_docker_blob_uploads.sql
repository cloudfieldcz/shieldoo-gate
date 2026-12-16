-- Migration 045_docker_blob_uploads
-- See sqlite/045 for rationale (#414).
CREATE TABLE IF NOT EXISTS docker_blob_uploads (
    id          SERIAL PRIMARY KEY,
    repo_id     INTEGER NOT NULL REFERENCES docker_repositories(id),
    blob_digest TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_docker_blob_uploads_uniq ON docker_blob_uploads(repo_id, blob_digest);

INSERT INTO docker_blob_uploads (repo_id, blob_digest, created_at)
SELECT r.repo_id, r.blob_digest, MIN(r.created_at)
FROM docker_blob_refs r
WHERE NOT EXISTS (
    SELECT 1 FROM docker_blob_uploads u
    WHERE u.repo_id = r.repo_id AND u.blob_digest = r.blob_digest
)
GROUP BY r.repo_id, r.blob_digest;
