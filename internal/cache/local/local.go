package local

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// Compile-time interface check.
var _ cache.CacheStore = (*LocalCacheStore)(nil)

// LocalCacheStore stores cached artifacts on the local filesystem.
// Layout: {basePath}/{seg1}/{seg2}/.../{segN}/artifact[.ext], one directory
// per artifact ID segment, each encoded with encodeSegment (see encoding.go).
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
// (cache.ArtifactKeySegments) and maps every segment to its on-disk directory
// name with encodeSegment. The result is injective and every element is a
// single safe path element, so the joined path can never leave the cache root
// or alias another ID's directory.
func artifactSegments(artifactID string) ([]string, error) {
	segments, err := cache.ArtifactKeySegments(artifactID)
	if err != nil {
		return nil, fmt.Errorf("local cache: %w", err)
	}
	encoded := make([]string, len(segments))
	for i, seg := range segments {
		enc, err := encodeSegment(seg)
		if err != nil {
			return nil, err
		}
		encoded[i] = enc
	}
	return encoded, nil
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
// SECURITY: encodes every name component with encodeSegment before joining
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

	// The artifact's file is "artifact[.ext]" (see finalName). Directories
	// written before #413 hold one file with a random temp basename; a single
	// such file is still served. Anything ambiguous (several candidates) is a
	// miss, so the adapter re-fetches and Put leaves exactly one file.
	var canonical, legacy []string
	for _, e := range entries {
		if e.IsDir() || isTempName(e.Name()) {
			continue
		}
		if isFinalName(e.Name()) {
			canonical = append(canonical, e.Name())
		} else {
			legacy = append(legacy, e.Name())
		}
	}
	switch {
	case len(canonical) == 1:
		return filepath.Join(dir, canonical[0]), nil
	case len(canonical) == 0 && len(legacy) == 1:
		return filepath.Join(dir, legacy[0]), nil
	}
	return "", cache.ErrNotFound
}

// finalBase is the deterministic file name of a cached artifact inside its
// ID directory. Re-putting an ID renames over the same name atomically.
const finalBase = "artifact"

// finalName returns finalBase plus the extension of the source file (kept so
// http.ServeFile picks the same Content-Type as before). Extensions outside
// [a-z0-9]{1,16} are dropped.
func finalName(localPath string) string {
	ext := filepath.Ext(localPath)
	if len(ext) < 2 || len(ext) > 17 {
		return finalBase
	}
	for i := 1; i < len(ext); i++ {
		c := ext[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return finalBase
		}
	}
	return finalBase + ext
}

// isFinalName reports whether name is a name finalName can produce.
func isFinalName(name string) bool {
	return name == finalBase || strings.HasPrefix(name, finalBase+".")
}

// isTempName reports whether a directory entry is a temp file (".tmp-" from
// copyFile, ".blob-tmp-" from PutBlob). Final names never start with '.', so
// Get, List and the cleanup in Put never touch a file that is still being
// written or was orphaned by a crash (#413).
func isTempName(name string) bool {
	return strings.HasPrefix(name, ".")
}

// RemoveStaleTemps deletes temp files (".tmp-*", ".blob-tmp-*") under the cache root
// whose modification time is older than maxAge, left behind by a crash
// mid-write. Fresh temp files belong to writes in progress and are kept. It
// returns the number of files removed.
func (s *LocalCacheStore) RemoveStaleTemps(maxAge time.Duration) (int, error) {
	cutoff := time.Now().Add(-maxAge)
	removed := 0
	err := filepath.WalkDir(s.basePath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() || !(strings.HasPrefix(d.Name(), ".tmp-") || strings.HasPrefix(d.Name(), ".blob-tmp-")) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil // vanished meanwhile (rename finished)
		}
		if info.ModTime().Before(cutoff) {
			if err := os.Remove(path); err == nil {
				removed++
			}
		}
		return nil
	})
	if err != nil {
		return removed, fmt.Errorf("local cache: removing stale temp files: %w", err)
	}
	return removed, nil
}

// Put copies localPath into the cache at the appropriate layout path.
// All name components are encoded (encodeSegment) to prevent path traversal.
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
	name := finalName(localPath)
	if err := copyFile(localPath, filepath.Join(dir, name)); err != nil {
		return err
	}

	// Remove every other regular file of this ID: legacy random-named files
	// and a final file with another extension. Temp files of concurrent
	// writes and subdirectories of longer IDs are left alone.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("local cache: reading directory %s: %w", dir, err)
	}
	for _, e := range entries {
		if e.IsDir() || isTempName(e.Name()) || e.Name() == name {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("local cache: removing stale file %s: %w", filepath.Join(dir, e.Name()), err)
		}
	}
	return nil
}

// Delete removes the artifact's own files. Directories of longer IDs nested
// under the artifact's directory (per-file IDs under a name:version ID) are
// left alone.
//
// SECURITY: encodes every name component with encodeSegment before joining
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
		if info.IsDir() || isTempName(info.Name()) {
			return nil
		}

		rel, err := filepath.Rel(s.basePath, path)
		if err != nil {
			return err
		}

		// <seg1>/.../<segN>/<file>: decode every directory name back to
		// its ID segment. Names encodeSegment cannot produce (blob store
		// paths, directories of the pre-#413 layout with uppercase letters)
		// are skipped.
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if len(parts) < 4 {
			return nil
		}
		segs := make([]string, len(parts)-1)
		for i, p := range parts[:len(parts)-1] {
			dec, ok := decodeSegment(p)
			if !ok {
				return nil
			}
			segs[i] = dec
		}

		if filter.Ecosystem != "" && filter.Ecosystem != segs[0] {
			return nil
		}
		if filter.Name != "" && filter.Name != segs[1] {
			return nil
		}

		id := strings.Join(segs, ":")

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
