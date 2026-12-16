package local

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// Compile-time interface check.
var _ cache.CacheStore = (*LocalCacheStore)(nil)

// validNameRe matches safe artifact name components (no path traversal characters).
var validNameRe = regexp.MustCompile(`^[a-zA-Z0-9._\-]+$`)

// LocalCacheStore stores cached artifacts on the local filesystem.
// Layout: {basePath}/{ecosystem}/{name}/{version}/{filename}
type LocalCacheStore struct {
	basePath  string
	maxSizeGB int64
}

// NewLocalCacheStore creates a new LocalCacheStore rooted at basePath.
// basePath is created if it does not already exist.
func NewLocalCacheStore(basePath string, maxSizeGB int64) (*LocalCacheStore, error) {
	if err := os.MkdirAll(basePath, 0o755); err != nil {
		return nil, fmt.Errorf("local cache: creating base directory %s: %w", basePath, err)
	}
	return &LocalCacheStore{basePath: basePath, maxSizeGB: maxSizeGB}, nil
}

// artifactSegments splits an artifact ID into its key segments
// (cache.ArtifactKeySegments) and validates every segment with validateName,
// so no segment can carry a path separator or traversal sequence.
func artifactSegments(artifactID string) ([]string, error) {
	segments, err := cache.ArtifactKeySegments(artifactID)
	if err != nil {
		return nil, fmt.Errorf("local cache: %w", err)
	}
	for _, seg := range segments {
		if err := validateName(seg); err != nil {
			return nil, err
		}
	}
	return segments, nil
}

// validateName returns an error if a name component is unsafe.
func validateName(s string) error {
	if strings.Contains(s, "..") || strings.ContainsAny(s, "/\\") {
		return fmt.Errorf("local cache: invalid name component %q: contains path traversal", s)
	}
	if !validNameRe.MatchString(s) {
		return fmt.Errorf("local cache: invalid name component %q: does not match allowed characters", s)
	}
	return nil
}

// artifactDir returns the directory holding the artifact's file: one
// directory level per ID segment (eco/name/version[/filename...]).
func (s *LocalCacheStore) artifactDir(segments []string) string {
	return filepath.Join(append([]string{s.basePath}, segments...)...)
}

// copyFile atomically copies src to dst via a temp file then rename.
func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("local cache: creating directory for %s: %w", dst, err)
	}

	srcF, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("local cache: opening source %s: %w", src, err)
	}
	defer srcF.Close()

	tmpF, err := os.CreateTemp(filepath.Dir(dst), ".tmp-")
	if err != nil {
		return fmt.Errorf("local cache: creating temp file: %w", err)
	}
	tmpPath := tmpF.Name()

	if _, err := io.Copy(tmpF, srcF); err != nil {
		tmpF.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("local cache: copying data to temp file: %w", err)
	}
	if err := tmpF.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("local cache: closing temp file: %w", err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("local cache: renaming temp file to %s: %w", dst, err)
	}
	return nil
}

// Get returns the local filesystem path of a cached artifact.
// It returns cache.ErrNotFound if no file exists for the given artifactID.
//
// SECURITY: validates every name component against validateName before joining
// into a filesystem path. Put already does this; doing it here too prevents a
// caller that read an artifact ID from the database (e.g. backfill loops) from
// smuggling traversal sequences if a future writer ever forgets to validate.
func (s *LocalCacheStore) Get(_ context.Context, artifactID string) (string, error) {
	segments, err := artifactSegments(artifactID)
	if err != nil {
		return "", err
	}

	dir := s.artifactDir(segments)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", cache.ErrNotFound
		}
		return "", fmt.Errorf("local cache: reading directory %s: %w", dir, err)
	}

	for _, e := range entries {
		if !e.IsDir() {
			return filepath.Join(dir, e.Name()), nil
		}
	}
	return "", cache.ErrNotFound
}

// Put copies localPath into the cache at the appropriate layout path.
// All name components are validated to prevent path traversal attacks.
//
// Every path segment comes from artifact.ID, parsed exactly as Get, Delete and
// List parse it; artifact.Name and artifact.Version are ignored. A Maven ID is
// maven[__<index>]:group:artifact:version with Name "group:artifact", so
// building the path from Name stored Maven where Get never looked (#402).
func (s *LocalCacheStore) Put(_ context.Context, artifact scanner.Artifact, localPath string) error {
	segments, err := artifactSegments(artifact.ID)
	if err != nil {
		return err
	}

	dir := s.artifactDir(segments)
	filename := filepath.Base(localPath)
	if filename == "." || filename == "" {
		filename = segments[1] + "-" + segments[2]
	}

	dst := filepath.Join(dir, filename)
	return copyFile(localPath, dst)
}

// Delete removes the artifact's own files. Directories of longer IDs nested
// under the artifact's directory (per-file IDs under a name:version ID) are
// left alone.
//
// SECURITY: validates every name component against validateName before joining
// into a filesystem path, mirroring Get/Put. The current caller resolves the ID
// from the artifacts table (already validated at Put time), but re-validating
// here keeps RemoveAll from becoming a traversal sink if a future caller ever
// passes an unvalidated ID.
func (s *LocalCacheStore) Delete(_ context.Context, artifactID string) error {
	segments, err := artifactSegments(artifactID)
	if err != nil {
		return err
	}

	// Remove only the artifact's own files. Subdirectories belong to longer
	// IDs that extend this one (a per-file Maven or PyPI ID under a GAV /
	// name:version ID) and must survive.
	dir := s.artifactDir(segments)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("local cache: reading directory %s: %w", dir, err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("local cache: removing %s: %w", filepath.Join(dir, e.Name()), err)
		}
	}
	_ = os.Remove(dir) // succeeds only when empty
	return nil
}

// List returns artifactIDs matching the optional filter.
func (s *LocalCacheStore) List(_ context.Context, filter cache.CacheFilter) ([]string, error) {
	seen := make(map[string]bool)
	var ids []string

	err := filepath.Walk(s.basePath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}

		rel, err := filepath.Rel(s.basePath, path)
		if err != nil {
			return err
		}

		parts := strings.Split(filepath.ToSlash(rel), "/")
		if len(parts) < 3 {
			return nil
		}
		eco, name := parts[0], parts[1]

		if filter.Ecosystem != "" && filter.Ecosystem != eco {
			return nil
		}
		if filter.Name != "" && filter.Name != name {
			return nil
		}

		id, ok := cache.ArtifactIDFromKey(filepath.ToSlash(rel))
		if !ok {
			return nil
		}

		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
		return nil
	})

	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("local cache: listing: %w", err)
	}
	return ids, nil
}

// Stats walks the cache tree and returns aggregate statistics.
func (s *LocalCacheStore) Stats(_ context.Context) (cache.CacheStats, error) {
	stats := cache.CacheStats{
		ByEcosystem: make(map[string]int64),
	}

	err := filepath.Walk(s.basePath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}

		stats.TotalItems++
		stats.TotalBytes += info.Size()

		rel, relErr := filepath.Rel(s.basePath, path)
		if relErr != nil {
			return relErr
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if len(parts) >= 1 {
			stats.ByEcosystem[parts[0]] += info.Size()
		}
		return nil
	})

	if err != nil && !os.IsNotExist(err) {
		return cache.CacheStats{}, fmt.Errorf("local cache: stats: %w", err)
	}
	return stats, nil
}
