-- Migration 045_docker_blob_uploads
-- Records which internal repository a pushed blob (layer, config or manifest)
-- was uploaded to (#414). Blob HEAD answers 200 and a manifest PUT may
-- reference a blob only when the blob was uploaded to the same repository, so
-- a digest known from another repository cannot be mounted by reference.
CREATE TABLE IF NOT EXISTS docker_blob_uploads (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_id     INTEGER NOT NULL REFERENCES docker_repositories(id),
    blob_digest TEXT NOT NULL,
    created_at  DATETIME NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_docker_blob_uploads_uniq ON docker_blob_uploads(repo_id, blob_digest);

-- Existing pushed images: every blob already referenced by a manifest in a
-- repository counts as uploaded there, so re-pushes keep working.
INSERT INTO docker_blob_uploads (repo_id, blob_digest, created_at)
SELECT r.repo_id, r.blob_digest, MIN(r.created_at)
FROM docker_blob_refs r
WHERE NOT EXISTS (
    SELECT 1 FROM docker_blob_uploads u
    WHERE u.repo_id = r.repo_id AND u.blob_digest = r.blob_digest
)
GROUP BY r.repo_id, r.blob_digest;
