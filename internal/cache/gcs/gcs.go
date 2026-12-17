// Package gcs implements the cache.CacheStore interface using Google Cloud Storage.
package gcs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	gcsstorage "cloud.google.com/go/storage"
	"github.com/rs/zerolog/log"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"

	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// Compile-time interface check.
var _ cache.CacheStore = (*GCSCacheStore)(nil)

// GCSCacheStore stores cached artifacts in a Google Cloud Storage bucket.
type GCSCacheStore struct {
	client *gcsstorage.Client
	bucket string
	prefix string

	// Cached stats with periodic refresh to avoid expensive list operations.
	statsMu        sync.RWMutex
	cachedStats    cache.CacheStats
	statsRefreshAt time.Time
}

const statsRefreshInterval = 5 * time.Minute

// NewGCSCacheStore creates a new GCSCacheStore from the given config.
// Authentication uses:
//  1. Explicit credentials file if CredentialsFile is set
//  2. GOOGLE_APPLICATION_CREDENTIALS env var or default credentials (workload identity)
func NewGCSCacheStore(cfg config.GCSCacheConfig) (*GCSCacheStore, error) {
	if cfg.Bucket == "" {
		return nil, fmt.Errorf("gcs cache: bucket is required")
	}

	ctx := context.Background()

	var opts []option.ClientOption
	if cfg.CredentialsFile != "" {
		opts = append(opts, option.WithCredentialsFile(cfg.CredentialsFile))
	}

	client, err := gcsstorage.NewClient(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("gcs cache: creating client: %w", err)
	}

	store := &GCSCacheStore{
		client: client,
		bucket: cfg.Bucket,
		prefix: strings.TrimSuffix(cfg.Prefix, "/"),
	}

	log.Info().
		Str("bucket", cfg.Bucket).
		Str("prefix", cfg.Prefix).
		Str("credentials_file", cfg.CredentialsFile).
		Msg("gcs cache store initialized")

	return store, nil
}

// objectKey builds the GCS object key for an artifact:
// {prefix}/{segment}/.../{segment}/{sha256}, one level per ':'-separated
// segment of the artifact ID, with '/' and '%' inside a segment escaped
// (see cache.ObjectKeySegments, #423).
func (s *GCSCacheStore) objectKey(segments []string, sha string) string {
	key := strings.Join(append(append([]string{}, segments...), sha), "/")
	if s.prefix != "" {
		key = s.prefix + "/" + key
	}
	return key
}

// objectKeyPrefixFromID builds the key prefix (ending in "/") under which the
// artifact's object sits. Used by Get/Delete, which do not know the sha256;
// only direct children of this prefix belong to the artifact
// (cache.IsDirectChild), deeper keys belong to longer IDs.
func (s *GCSCacheStore) objectKeyPrefixFromID(artifactID string) (string, error) {
	segments, err := cache.ObjectKeySegments(artifactID)
	if err != nil {
		return "", fmt.Errorf("gcs cache: %w", err)
	}
	prefix := strings.Join(segments, "/")
	if s.prefix != "" {
		prefix = s.prefix + "/" + prefix
	}
	return prefix + "/", nil
}

// artifactObjectKey returns the object key Put writes for artifact. It is
// derived from artifact.ID alone, exactly as Get, Delete and List derive it,
// so the stored object is always a direct child of
// objectKeyPrefixFromID(artifact.ID). artifact.Name and artifact.Version are
// deliberately ignored: a Maven name is "group:artifact", and building the
// key from it made Put and Get disagree so Maven never hit the cache (#402).
func (s *GCSCacheStore) artifactObjectKey(artifact scanner.Artifact, sha string) (string, error) {
	segments, err := cache.ObjectKeySegments(artifact.ID)
	if err != nil {
		return "", fmt.Errorf("gcs cache: %w", err)
	}
	return s.objectKey(segments, sha), nil
}

// Put uploads a local file to GCS.
func (s *GCSCacheStore) Put(ctx context.Context, artifact scanner.Artifact, localPath string) error {
	sha := artifact.SHA256

	if sha == "" {
		computed, err := computeFileSHA256(localPath)
		if err != nil {
			return fmt.Errorf("gcs cache: computing SHA256 for %s: %w", localPath, err)
		}
		sha = computed
	}

	key, err := s.artifactObjectKey(artifact, sha)
	if err != nil {
		return fmt.Errorf("gcs cache: parsing artifact ID %s: %w", artifact.ID, err)
	}

	f, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("gcs cache: opening local file %s: %w", localPath, err)
	}
	defer f.Close()

	writer := s.client.Bucket(s.bucket).Object(key).NewWriter(ctx)
	if _, err := io.Copy(writer, f); err != nil {
		writer.Close()
		return fmt.Errorf("gcs cache: uploading %s to gs://%s/%s: %w", localPath, s.bucket, key, err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("gcs cache: finalizing upload to gs://%s/%s: %w", s.bucket, key, err)
	}
	// The key embeds the content sha256: drop the ID's other objects, so a
	// changed content (a Docker tag moved by sync) never leaves the old
	// object for Get to pick (#416).
	prefix, err := s.objectKeyPrefixFromID(artifact.ID)
	if err != nil {
		return err
	}
	if err := s.deleteDirectChildren(ctx, prefix, key); err != nil {
		return fmt.Errorf("gcs cache: removing stale objects of %s: %w", artifact.ID, err)
	}

	log.Debug().
		Str("key", key).
		Str("bucket", s.bucket).
		Str("sha256", sha).
		Msg("gcs cache: artifact uploaded")

	return nil
}

// Get downloads the artifact from GCS to a temp file and returns the temp path.
// MANDATORY: SHA256 integrity is verified after download. If the hash in the
// object key does not match the downloaded content, the temp file is removed
// and an error is returned.
func (s *GCSCacheStore) Get(ctx context.Context, artifactID string) (string, error) {
	prefix, err := s.objectKeyPrefixFromID(artifactID)
	if err != nil {
		return "", err
	}

	// List objects under the artifact prefix to find the actual key (which
	// includes sha256). Only a direct child is this artifact's object: keys
	// nested deeper belong to longer IDs that extend this one (a per-file
	// Maven ID under a legacy GAV ID) and must never be served for it.
	// Delimiter "/" lists one level only (deeper keys come back as synthetic
	// prefix entries with an empty Name); IsDirectChild re-checks every key.
	it := s.client.Bucket(s.bucket).Objects(ctx, &gcsstorage.Query{
		Prefix:    prefix,
		Delimiter: "/",
	})

	key := ""
	for key == "" {
		attrs, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return "", cache.ErrNotFound
		}
		if err != nil {
			return "", fmt.Errorf("gcs cache: listing objects for %s: %w", artifactID, err)
		}
		if cache.IsDirectChild(prefix, attrs.Name) {
			key = attrs.Name
		}
	}

	// Extract expected SHA256 from the key (last path segment).
	keyParts := strings.Split(key, "/")
	expectedSHA := keyParts[len(keyParts)-1]

	// Download to temp file.
	reader, err := s.client.Bucket(s.bucket).Object(key).NewReader(ctx)
	if err != nil {
		return "", fmt.Errorf("gcs cache: downloading gs://%s/%s: %w", s.bucket, key, err)
	}
	defer reader.Close()

	tmpFile, err := os.CreateTemp("", "shieldoo-gcs-cache-*")
	if err != nil {
		return "", fmt.Errorf("gcs cache: creating temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	// Write and compute SHA256 simultaneously.
	hasher := sha256.New()
	writer := io.MultiWriter(tmpFile, hasher)

	if _, err := io.Copy(writer, reader); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return "", fmt.Errorf("gcs cache: writing temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath)
		return "", fmt.Errorf("gcs cache: closing temp file: %w", err)
	}

	// SECURITY: Verify SHA256 integrity.
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA != "" && actualSHA != expectedSHA {
		os.Remove(tmpPath)
		log.Error().
			Str("artifact_id", artifactID).
			Str("expected_sha256", expectedSHA).
			Str("actual_sha256", actualSHA).
			Msg("CRITICAL: gcs cache integrity check failed — downloaded content does not match expected SHA256")
		return "", fmt.Errorf("gcs cache: integrity check failed for %s: expected SHA256 %s, got %s", artifactID, expectedSHA, actualSHA)
	}

	log.Debug().
		Str("artifact_id", artifactID).
		Str("tmp_path", tmpPath).
		Msg("gcs cache: artifact downloaded and verified")

	// Schedule background cleanup of temp file after 5 minutes.
	go func() {
		time.Sleep(5 * time.Minute)
		if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
			log.Warn().Err(err).Str("path", tmpPath).Msg("gcs cache: failed to clean up temp file")
		}
	}()

	return tmpPath, nil
}

// Delete removes the artifact object(s) from GCS.
func (s *GCSCacheStore) Delete(ctx context.Context, artifactID string) error {
	prefix, err := s.objectKeyPrefixFromID(artifactID)
	if err != nil {
		return err
	}
	if err := s.deleteDirectChildren(ctx, prefix, ""); err != nil {
		return fmt.Errorf("gcs cache: deleting %s: %w", artifactID, err)
	}
	return nil
}

// deleteDirectChildren deletes the objects directly under prefix (one
// artifact ID's own objects; deeper keys belong to longer IDs), except keep.
func (s *GCSCacheStore) deleteDirectChildren(ctx context.Context, prefix, keep string) error {
	// Delimiter "/" lists one level only (deeper keys come back as synthetic
	// prefix entries with an empty Name); IsDirectChild re-checks every key.
	it := s.client.Bucket(s.bucket).Objects(ctx, &gcsstorage.Query{
		Prefix:    prefix,
		Delimiter: "/",
	})

	for {
		attrs, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return fmt.Errorf("listing objects under %s: %w", prefix, err)
		}
		if attrs.Name == keep || !cache.IsDirectChild(prefix, attrs.Name) {
			continue
		}
		if err := s.client.Bucket(s.bucket).Object(attrs.Name).Delete(ctx); err != nil {
			return fmt.Errorf("deleting gs://%s/%s: %w", s.bucket, attrs.Name, err)
		}
	}
	return nil
}

// List returns artifactIDs matching the optional filter.
func (s *GCSCacheStore) List(ctx context.Context, filter cache.CacheFilter) ([]string, error) {
	listPrefix := ""
	if s.prefix != "" {
		listPrefix = s.prefix + "/"
	}
	if filter.Ecosystem != "" {
		listPrefix += filter.Ecosystem + "/"
		if filter.Name != "" {
			listPrefix += filter.Name + "/"
		}
	}

	var ids []string
	seen := make(map[string]bool)

	it := s.client.Bucket(s.bucket).Objects(ctx, &gcsstorage.Query{
		Prefix: listPrefix,
	})

	for {
		attrs, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("gcs cache: listing objects: %w", err)
		}

		key := attrs.Name
		rel := key
		if s.prefix != "" {
			rel = strings.TrimPrefix(key, s.prefix+"/")
		}

		id, ok := cache.ArtifactIDFromKey(rel)
		if !ok {
			continue
		}

		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}

	return ids, nil
}

// Stats returns aggregate cache statistics. Results are cached in memory
// and refreshed at most every 5 minutes to avoid expensive list operations.
func (s *GCSCacheStore) Stats(ctx context.Context) (cache.CacheStats, error) {
	s.statsMu.RLock()
	if time.Now().Before(s.statsRefreshAt) {
		stats := s.cachedStats
		s.statsMu.RUnlock()
		return stats, nil
	}
	s.statsMu.RUnlock()

	stats := cache.CacheStats{
		ByEcosystem: make(map[string]int64),
	}

	listPrefix := ""
	if s.prefix != "" {
		listPrefix = s.prefix + "/"
	}

	it := s.client.Bucket(s.bucket).Objects(ctx, &gcsstorage.Query{
		Prefix: listPrefix,
	})

	for {
		attrs, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return cache.CacheStats{}, fmt.Errorf("gcs cache: stats listing: %w", err)
		}

		stats.TotalItems++
		stats.TotalBytes += attrs.Size

		key := attrs.Name
		rel := key
		if s.prefix != "" {
			rel = strings.TrimPrefix(key, s.prefix+"/")
		}
		parts := strings.Split(rel, "/")
		if len(parts) >= 1 {
			stats.ByEcosystem[parts[0]] += attrs.Size
		}
	}

	s.statsMu.Lock()
	s.cachedStats = stats
	s.statsRefreshAt = time.Now().Add(statsRefreshInterval)
	s.statsMu.Unlock()

	return stats, nil
}

// computeFileSHA256 computes the SHA256 hex digest of a file.
func computeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
