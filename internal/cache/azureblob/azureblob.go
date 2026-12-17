// Package azureblob implements the cache.CacheStore interface using Azure Blob Storage.
package azureblob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// Compile-time interface check.
var _ cache.CacheStore = (*AzureBlobStore)(nil)

// AzureBlobStore stores cached artifacts in an Azure Blob Storage container.
type AzureBlobStore struct {
	client        *azblob.Client
	containerName string
	prefix        string

	// Cached stats with periodic refresh to avoid expensive list operations.
	statsMu        sync.RWMutex
	cachedStats    cache.CacheStats
	statsRefreshAt time.Time
}

const statsRefreshInterval = 5 * time.Minute

// NewAzureBlobStore creates a new AzureBlobStore from the given config.
// Authentication is resolved in this order:
//  1. Connection string from the env var named in ConnectionStrEnv
//  2. DefaultAzureCredential (managed identity, CLI, env vars)
func NewAzureBlobStore(cfg config.AzureBlobConfig) (*AzureBlobStore, error) {
	if cfg.ContainerName == "" {
		return nil, fmt.Errorf("azure blob cache: container_name is required")
	}
	if cfg.AccountName == "" && cfg.ConnectionStrEnv == "" {
		return nil, fmt.Errorf("azure blob cache: account_name or connection_string_env is required")
	}

	var client *azblob.Client
	var err error

	// Try connection string first if configured.
	if cfg.ConnectionStrEnv != "" {
		connStr := os.Getenv(cfg.ConnectionStrEnv)
		if connStr == "" {
			log.Warn().Str("env_var", cfg.ConnectionStrEnv).Msg("azure blob cache: connection_string_env references an unset environment variable")
		}
		if connStr != "" {
			client, err = azblob.NewClientFromConnectionString(connStr, nil)
			if err != nil {
				return nil, fmt.Errorf("azure blob cache: creating client from connection string: %w", err)
			}
		}
	}

	// Fall back to DefaultAzureCredential with account name.
	if client == nil {
		if cfg.AccountName == "" {
			return nil, fmt.Errorf("azure blob cache: account_name is required when connection string is not available")
		}
		cred, err := azidentity.NewDefaultAzureCredential(nil)
		if err != nil {
			return nil, fmt.Errorf("azure blob cache: creating default credential: %w", err)
		}
		serviceURL := fmt.Sprintf("https://%s.blob.core.windows.net", cfg.AccountName)
		client, err = azblob.NewClient(serviceURL, cred, nil)
		if err != nil {
			return nil, fmt.Errorf("azure blob cache: creating client with default credential: %w", err)
		}
	}

	store := &AzureBlobStore{
		client:        client,
		containerName: cfg.ContainerName,
		prefix:        strings.TrimSuffix(cfg.Prefix, "/"),
	}

	// Ensure the container exists. The Azure SDK's UploadFile does not
	// auto-create the container, so a first-deploy or fresh Azurite/storage
	// account would otherwise fail every Get/Put with ContainerNotFound.
	// 409 ContainerAlreadyExists is the expected steady-state response.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := client.CreateContainer(ctx, cfg.ContainerName, nil); err != nil {
		if !strings.Contains(err.Error(), "ContainerAlreadyExists") {
			log.Warn().Err(err).Str("container", cfg.ContainerName).
				Msg("azure blob cache: ensure-container failed; subsequent Get/Put may fail with ContainerNotFound")
		}
	}

	log.Info().
		Str("account_name", cfg.AccountName).
		Str("container", cfg.ContainerName).
		Str("prefix", cfg.Prefix).
		Msg("azure blob cache store initialized")

	return store, nil
}

// objectKey builds the blob key for an artifact:
// {prefix}/{segment}/.../{segment}/{sha256}, one level per ':'-separated
// segment of the artifact ID, with '/' and '%' inside a segment escaped
// (see cache.ObjectKeySegments, #423).
func (s *AzureBlobStore) objectKey(segments []string, sha string) string {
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
func (s *AzureBlobStore) objectKeyPrefixFromID(artifactID string) (string, error) {
	segments, err := cache.ObjectKeySegments(artifactID)
	if err != nil {
		return "", fmt.Errorf("azure blob cache: %w", err)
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
func (s *AzureBlobStore) artifactObjectKey(artifact scanner.Artifact, sha string) (string, error) {
	segments, err := cache.ObjectKeySegments(artifact.ID)
	if err != nil {
		return "", fmt.Errorf("azure blob cache: %w", err)
	}
	return s.objectKey(segments, sha), nil
}

// Put uploads a local file to Azure Blob Storage.
func (s *AzureBlobStore) Put(ctx context.Context, artifact scanner.Artifact, localPath string) error {
	sha := artifact.SHA256

	if sha == "" {
		computed, err := computeFileSHA256(localPath)
		if err != nil {
			return fmt.Errorf("azure blob cache: computing SHA256 for %s: %w", localPath, err)
		}
		sha = computed
	}

	key, err := s.artifactObjectKey(artifact, sha)
	if err != nil {
		return fmt.Errorf("azure blob cache: parsing artifact ID %s: %w", artifact.ID, err)
	}

	f, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("azure blob cache: opening local file %s: %w", localPath, err)
	}
	defer f.Close()

	_, err = s.client.UploadFile(ctx, s.containerName, key, f, nil)
	if err != nil {
		return fmt.Errorf("azure blob cache: uploading %s to %s/%s: %w", localPath, s.containerName, key, err)
	}
	// The name embeds the content sha256: drop the ID's other blobs, so a
	// changed content (a Docker tag moved by sync) never leaves the old blob
	// for Get to pick (#416).
	prefix, err := s.objectKeyPrefixFromID(artifact.ID)
	if err != nil {
		return err
	}
	if err := s.deleteDirectChildren(ctx, prefix, key); err != nil {
		return fmt.Errorf("azure blob cache: removing stale blobs of %s: %w", artifact.ID, err)
	}

	log.Debug().
		Str("key", key).
		Str("container", s.containerName).
		Str("sha256", sha).
		Msg("azure blob cache: artifact uploaded")

	return nil
}

// Get downloads the artifact from Azure Blob Storage to a temp file and returns the temp path.
// MANDATORY: SHA256 integrity is verified after download. If the hash in the
// object key does not match the downloaded content, the temp file is removed
// and an error is returned.
func (s *AzureBlobStore) Get(ctx context.Context, artifactID string) (string, error) {
	prefix, err := s.objectKeyPrefixFromID(artifactID)
	if err != nil {
		return "", err
	}

	// List blobs under the artifact prefix to find the actual key (which includes sha256).
	// Only a direct child of the prefix is this artifact's blob: deeper names
	// belong to longer IDs that extend this one (a per-file Maven ID under a
	// legacy GAV ID) and must never be served for it.
	// Hierarchy listing with delimiter "/" returns one level only (deeper
	// names come back as blob prefixes); IsDirectChild re-checks every name.
	pager := s.containerClient().NewListBlobsHierarchyPager("/", &container.ListBlobsHierarchyOptions{
		Prefix: &prefix,
	})

	var blobName string
	for blobName == "" && pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return "", fmt.Errorf("azure blob cache: listing blobs for %s: %w", artifactID, err)
		}
		for _, item := range page.Segment.BlobItems {
			if item.Name != nil && cache.IsDirectChild(prefix, *item.Name) {
				blobName = *item.Name
				break
			}
		}
	}
	if blobName == "" {
		return "", cache.ErrNotFound
	}

	// Extract expected SHA256 from the key (last path segment).
	keyParts := strings.Split(blobName, "/")
	expectedSHA := keyParts[len(keyParts)-1]

	// Download to temp file.
	resp, err := s.client.DownloadStream(ctx, s.containerName, blobName, nil)
	if err != nil {
		return "", fmt.Errorf("azure blob cache: downloading %s/%s: %w", s.containerName, blobName, err)
	}
	defer resp.Body.Close()

	tmpFile, err := os.CreateTemp("", "shieldoo-azblob-cache-*")
	if err != nil {
		return "", fmt.Errorf("azure blob cache: creating temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	// Write and compute SHA256 simultaneously.
	hasher := sha256.New()
	writer := io.MultiWriter(tmpFile, hasher)

	if _, err := io.Copy(writer, resp.Body); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return "", fmt.Errorf("azure blob cache: writing temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath)
		return "", fmt.Errorf("azure blob cache: closing temp file: %w", err)
	}

	// SECURITY: Verify SHA256 integrity.
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA != "" && actualSHA != expectedSHA {
		os.Remove(tmpPath)
		log.Error().
			Str("artifact_id", artifactID).
			Str("expected_sha256", expectedSHA).
			Str("actual_sha256", actualSHA).
			Msg("CRITICAL: azure blob cache integrity check failed — downloaded content does not match expected SHA256")
		return "", fmt.Errorf("azure blob cache: integrity check failed for %s: expected SHA256 %s, got %s", artifactID, expectedSHA, actualSHA)
	}

	log.Debug().
		Str("artifact_id", artifactID).
		Str("tmp_path", tmpPath).
		Msg("azure blob cache: artifact downloaded and verified")

	// Schedule background cleanup of temp file after 5 minutes.
	go func() {
		time.Sleep(5 * time.Minute)
		if err := os.Remove(tmpPath); err != nil && !os.IsNotExist(err) {
			log.Warn().Err(err).Str("path", tmpPath).Msg("azure blob cache: failed to clean up temp file")
		}
	}()

	return tmpPath, nil
}

// Delete removes the artifact blob(s) from Azure Blob Storage.
func (s *AzureBlobStore) Delete(ctx context.Context, artifactID string) error {
	prefix, err := s.objectKeyPrefixFromID(artifactID)
	if err != nil {
		return err
	}
	if err := s.deleteDirectChildren(ctx, prefix, ""); err != nil {
		return fmt.Errorf("azure blob cache: deleting %s: %w", artifactID, err)
	}
	return nil
}

// deleteDirectChildren deletes the blobs directly under prefix (one artifact
// ID's own blobs; deeper names belong to longer IDs), except keep.
func (s *AzureBlobStore) deleteDirectChildren(ctx context.Context, prefix, keep string) error {
	pager := s.containerClient().NewListBlobsHierarchyPager("/", &container.ListBlobsHierarchyOptions{
		Prefix: &prefix,
	})

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("listing blobs under %s: %w", prefix, err)
		}
		for _, blob := range page.Segment.BlobItems {
			if blob.Name == nil || *blob.Name == keep || !cache.IsDirectChild(prefix, *blob.Name) {
				continue
			}
			_, err := s.client.DeleteBlob(ctx, s.containerName, *blob.Name, nil)
			if err != nil {
				return fmt.Errorf("deleting %s/%s: %w", s.containerName, *blob.Name, err)
			}
		}
	}
	return nil
}

// List returns artifactIDs matching the optional filter.
func (s *AzureBlobStore) List(ctx context.Context, filter cache.CacheFilter) ([]string, error) {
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

	pager := s.client.NewListBlobsFlatPager(s.containerName, &azblob.ListBlobsFlatOptions{
		Prefix: &listPrefix,
	})

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("azure blob cache: listing blobs: %w", err)
		}
		for _, blob := range page.Segment.BlobItems {
			key := *blob.Name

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
	}

	return ids, nil
}

// Stats returns aggregate cache statistics. Results are cached in memory
// and refreshed at most every 5 minutes to avoid expensive list operations.
func (s *AzureBlobStore) Stats(ctx context.Context) (cache.CacheStats, error) {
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

	pager := s.client.NewListBlobsFlatPager(s.containerName, &azblob.ListBlobsFlatOptions{
		Prefix: &listPrefix,
	})

	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return cache.CacheStats{}, fmt.Errorf("azure blob cache: stats listing: %w", err)
		}
		for _, blob := range page.Segment.BlobItems {
			stats.TotalItems++
			if blob.Properties != nil && blob.Properties.ContentLength != nil {
				stats.TotalBytes += *blob.Properties.ContentLength
			}

			key := *blob.Name
			rel := key
			if s.prefix != "" {
				rel = strings.TrimPrefix(key, s.prefix+"/")
			}
			parts := strings.Split(rel, "/")
			if len(parts) >= 1 && blob.Properties != nil && blob.Properties.ContentLength != nil {
				stats.ByEcosystem[parts[0]] += *blob.Properties.ContentLength
			}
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

// containerClient returns the client of the cache container (hierarchy
// listing is only available on the container client).
func (s *AzureBlobStore) containerClient() *container.Client {
	return s.client.ServiceClient().NewContainerClient(s.containerName)
}

// int32Ptr is a helper to create an *int32.
func int32Ptr(v int32) *int32 {
	return &v
}
