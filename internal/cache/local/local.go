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

// parseArtifactID splits "eco:name:version[:filename]" into its components.
// filename is empty string for 3-segment IDs.
func parseArtifactID(artifactID string) (eco, name, version, filename string, err error) {
	parts := strings.SplitN(artifactID, ":", 4)
	if len(parts) < 3 {
		return "", "", "", "", fmt.Errorf("local cache: invalid artifact ID %q: expected eco:name:version[:filename]", artifactID)
	}
	if len(parts) == 4 {
		return parts[0], parts[1], parts[2], parts[3], nil
	}
	return parts[0], parts[1], parts[2], "", nil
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

// artifactDir returns the directory path for the given eco/name/version[/filename].
// When filename is non-empty, it adds an extra directory level for platform variants.
func (s *LocalCacheStore) artifactDir(eco, name, version, filename string) string {
	if filename != "" {
		return filepath.Join(s.basePath, eco, name, version, filename)
	}
	return filepath.Join(s.basePath, eco, name, version)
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
	eco, name, version, filename, err := parseArtifactID(artifactID)
	if err != nil {
		return "", err
	}
	components := []string{eco, name, version}
	if filename != "" {
		components = append(components, filename)
	}
	for _, component := range components {
		if err := validateName(component); err != nil {
			return "", err
		}
	}

	dir := s.artifactDir(eco, name, version, filename)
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
	eco, name, version, filenameFromID, err := parseArtifactID(artifact.ID)
	if err != nil {
		return err
	}

	components := []string{eco, name, version}
	if filenameFromID != "" {
		components = append(components, filenameFromID)
	}
	for _, component := range components {
		if err := validateName(component); err != nil {
			return err
		}
	}

	dir := s.artifactDir(eco, name, version, filenameFromID)
	filename := filepath.Base(localPath)
	if filename == "." || filename == "" {
		filename = name + "-" + version
	}

	dst := filepath.Join(dir, filename)
	return copyFile(localPath, dst)
}

// Delete removes the artifact directory and all its contents.
// For 4-segment IDs, only the filename subdirectory is removed, not the entire version directory.
//
// SECURITY: validates every name component against validateName before joining
// into a filesystem path, mirroring Get/Put. The current caller resolves the ID
// from the artifacts table (already validated at Put time), but re-validating
// here keeps RemoveAll from becoming a traversal sink if a future caller ever
// passes an unvalidated ID.
func (s *LocalCacheStore) Delete(_ context.Context, artifactID string) error {
	eco, name, version, filename, err := parseArtifactID(artifactID)
	if err != nil {
		return err
	}
	components := []string{eco, name, version}
	if filename != "" {
		components = append(components, filename)
	}
	for _, component := range components {
		if err := validateName(component); err != nil {
			return err
		}
	}

	dir := s.artifactDir(eco, name, version, filename)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("local cache: removing %s: %w", dir, err)
	}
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

		var id string
		if len(parts) >= 5 {
			// 4-segment layout: eco/name/version/filename/cachefile
			id = eco + ":" + name + ":" + parts[2] + ":" + parts[3]
		} else {
			// 3-segment layout: eco/name/version/cachefile
			id = eco + ":" + name + ":" + parts[2]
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
