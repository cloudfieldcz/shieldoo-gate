package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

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

// MaxManifestBlobRefs caps the blob references a pushed manifest may carry
// (config + layers + child manifests); real images stay far below it.
const MaxManifestBlobRefs = 1000

// ErrTooManyBlobRefs is returned by MissingRepoBlobs for more than
// MaxManifestBlobRefs digests.
var ErrTooManyBlobRefs = errors.New("docker push: manifest references too many blobs")

// missingRepoBlobsBatch bounds the IN (...) list of one lookup query.
const missingRepoBlobsBatch = 100

// MissingRepoBlobs returns the digests that were not uploaded to repo repoID,
// in input order and without duplicates. A manifest PUT that references any of
// them is rejected with MANIFEST_BLOB_UNKNOWN, so a digest known from another
// repository cannot be mounted by reference (#414). At most
// MaxManifestBlobRefs digests (ErrTooManyBlobRefs otherwise), looked up in
// batches of missingRepoBlobsBatch.
func MissingRepoBlobs(ctx context.Context, db *config.GateDB, repoID int64, digests []string) ([]string, error) {
	if len(digests) > MaxManifestBlobRefs {
		return nil, fmt.Errorf("%w: %d > %d", ErrTooManyBlobRefs, len(digests), MaxManifestBlobRefs)
	}
	seen := make(map[string]bool, len(digests))
	unique := make([]string, 0, len(digests))
	for _, d := range digests {
		if !seen[d] {
			seen[d] = true
			unique = append(unique, d)
		}
	}
	present := make(map[string]bool, len(unique))
	for start := 0; start < len(unique); start += missingRepoBlobsBatch {
		batch := unique[start:min(start+missingRepoBlobsBatch, len(unique))]
		args := make([]any, 0, len(batch)+1)
		args = append(args, repoID)
		for _, d := range batch {
			args = append(args, d)
		}
		var found []string
		q := `SELECT blob_digest FROM docker_blob_uploads WHERE repo_id = ? AND blob_digest IN (?` + strings.Repeat(", ?", len(batch)-1) + `)`
		if err := db.SelectContext(ctx, &found, db.Rebind(q), args...); err != nil {
			return nil, fmt.Errorf("docker blob uploads: checking %d digests: %w", len(batch), err)
		}
		for _, d := range found {
			present[d] = true
		}
	}
	var missing []string
	for _, d := range unique {
		if !present[d] {
			missing = append(missing, d)
		}
	}
	return missing, nil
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
		Config struct {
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
