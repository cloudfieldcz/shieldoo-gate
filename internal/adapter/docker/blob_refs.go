package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
)

// RecordBlobRefs sets the blob digests that manifestArtifactID references in
// repo repoID, replacing any refs recorded for it before. Called at
// manifest-allow time. Replacing matters when a tag moves to a new manifest:
// the artifact id (docker:name:tag) keeps one status, so the previous
// manifest's layers must stop being served through it (#414). Idempotent; runs
// in one transaction so a concurrent layer GET never sees an empty set.
func RecordBlobRefs(db *config.GateDB, repoID int64, manifestArtifactID string, digests []string) error {
	tx, err := db.Beginx()
	if err != nil {
		return fmt.Errorf("docker blob refs: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(
		tx.Rebind(`DELETE FROM docker_blob_refs WHERE repo_id = ? AND manifest_artifact_id = ?`),
		repoID, manifestArtifactID,
	); err != nil {
		return fmt.Errorf("docker blob refs: clearing %s: %w", manifestArtifactID, err)
	}
	now := time.Now().UTC()
	for _, d := range digests {
		if d == "" {
			continue
		}
		if _, err := tx.Exec(
			tx.Rebind(`INSERT INTO docker_blob_refs (repo_id, blob_digest, manifest_artifact_id, created_at)
			           VALUES (?, ?, ?, ?)
			           ON CONFLICT (repo_id, blob_digest, manifest_artifact_id) DO NOTHING`),
			repoID, d, manifestArtifactID, now,
		); err != nil {
			return fmt.Errorf("docker blob refs: recording %s: %w", d, err)
		}
	}
	return tx.Commit()
}

// RecordBlobUpload records, idempotently, that blobDigest (a layer, config or
// manifest) was uploaded to repo repoID (#414).
func RecordBlobUpload(ctx context.Context, db *config.GateDB, repoID int64, blobDigest string) error {
	_, err := db.ExecContext(ctx,
		db.Rebind(`INSERT INTO docker_blob_uploads (repo_id, blob_digest, created_at)
		           VALUES (?, ?, ?)
		           ON CONFLICT (repo_id, blob_digest) DO NOTHING`),
		repoID, blobDigest, time.Now().UTC(),
	)
	if err != nil {
		return fmt.Errorf("docker blob uploads: recording %s: %w", blobDigest, err)
	}
	return nil
}

// MissingRepoBlobs returns the digests that were not uploaded to repo repoID,
// in input order. A manifest PUT that references any of them is rejected with
// MANIFEST_BLOB_UNKNOWN, so a digest known from another repository cannot be
// mounted by reference (#414).
func MissingRepoBlobs(ctx context.Context, db *config.GateDB, repoID int64, digests []string) ([]string, error) {
	var missing []string
	for _, d := range digests {
		var n int
		if err := db.GetContext(ctx, &n,
			db.Rebind(`SELECT COUNT(*) FROM docker_blob_uploads WHERE repo_id = ? AND blob_digest = ?`),
			repoID, d,
		); err != nil {
			return nil, fmt.Errorf("docker blob uploads: checking %s: %w", d, err)
		}
		if n == 0 {
			missing = append(missing, d)
		}
	}
	return missing, nil
}

// recordManifestBlobRefs parses the manifest body for config/layer/sub-manifest
// digests, appends the manifest's own digest, and records the references so layer
// serving can be gated by quarantine status. Non-fatal: a failure means serving
// falls back to deny for the unrecorded layers.
func (a *DockerAdapter) recordManifestBlobRefs(repoID int64, manifestArtifactID, manifestDigest string, body []byte) {
	refDigests := parseManifestBlobDigests(body)
	refDigests = append(refDigests, manifestDigest)
	if err := RecordBlobRefs(a.db, repoID, manifestArtifactID, refDigests); err != nil {
		log.Error().Err(err).Str("artifact", manifestArtifactID).Msg("docker push: failed to record blob refs")
	}
}

// BlobServable reports whether blobDigest is referenced by at least one manifest
// in repoID that the requesting project (from ctx) may pull: its status passes
// adapter.QuarantineBlocks (hard/soft quarantine, PENDING_SCAN, project
// overrides) and eng.EvaluateLicensesOnly does not block it (project DENY
// override, project license policy). These are the manifest serve gates, so a
// layer is never served for an image the project is refused (#397). One
// indexed lookup + bounded per-manifest checks (usually one). No object-store
// I/O, no manifest parsing. eng may be nil (status gate only).
func BlobServable(ctx context.Context, db *config.GateDB, eng *policy.Engine, repoID int64, blobDigest string) (bool, error) {
	var artifactIDs []string
	if err := db.SelectContext(ctx, &artifactIDs,
		db.Rebind(`SELECT manifest_artifact_id FROM docker_blob_refs WHERE repo_id = ? AND blob_digest = ?`),
		repoID, blobDigest,
	); err != nil {
		return false, err
	}
	for _, aid := range artifactIDs {
		status, err := adapter.GetArtifactStatus(db, aid)
		if err != nil {
			return false, err
		}
		if adapter.QuarantineBlocks(ctx, db, eng, aid, status) {
			continue
		}
		if eng != nil && eng.EvaluateLicensesOnly(ctx, aid).Action == policy.ActionBlock {
			continue
		}
		return true, nil
	}
	return false, nil
}

// parseManifestBlobDigests extracts config + layer digests (single manifest) and
// sub-manifest digests (manifest list / image index). For a manifest list, each
// child manifest is pushed separately and records its OWN config/layer refs, so a
// child's layers are gated by that child's quarantine status.
func parseManifestBlobDigests(manifestBytes []byte) []string {
	var m struct {
		Config    struct {
			Digest string `json:"digest"`
		} `json:"config"`
		Layers []struct {
			Digest string `json:"digest"`
		} `json:"layers"`
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return nil
	}
	var out []string
	if m.Config.Digest != "" {
		out = append(out, m.Config.Digest)
	}
	for _, l := range m.Layers {
		if l.Digest != "" {
			out = append(out, l.Digest)
		}
	}
	for _, sub := range m.Manifests {
		if sub.Digest != "" {
			out = append(out, sub.Digest)
		}
	}
	return out
}
