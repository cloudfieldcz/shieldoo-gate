package local_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Re-putting an ID (Docker tag moved to a new digest) replaces the content
// instead of adding a second file next to the old one (#413 review I2).
func TestLocalCacheStore_Put_Twice_LeavesSingleFile(t *testing.T) {
	store, base := newTestStore(t)
	ctx := context.Background()
	id := "pypi:requests:2.31.0"
	require.NoError(t, store.Put(ctx, scanner.Artifact{ID: id}, writeTempFile(t, "old")))
	require.NoError(t, store.Put(ctx, scanner.Artifact{ID: id}, writeTempFile(t, "new")))
	assert.Len(t, regularFiles(t, artifactDir(base)), 1)
	p, err := store.Get(ctx, id)
	require.NoError(t, err)
	data, _ := os.ReadFile(p)
	assert.Equal(t, "new", string(data))
}

func TestLocalCacheStore_Put_DockerTagMove_ServesNewManifest(t *testing.T) {
	store, base := newTestStore(t)
	ctx := context.Background()
	id := "docker:library_nginx:latest"
	// Distinct temp basenames, as docker.go's CreateTemp produces; "zzz" sorts
	// after "aaa", so the old file would win a "first entry" Get.
	oldSrc := filepath.Join(t.TempDir(), "shieldoo-gate-docker-manifest-aaa.json")
	newSrc := filepath.Join(t.TempDir(), "shieldoo-gate-docker-manifest-zzz.json")
	require.NoError(t, os.WriteFile(oldSrc, []byte(`{"digest":"old"}`), 0o644))
	require.NoError(t, os.WriteFile(newSrc, []byte(`{"digest":"new"}`), 0o644))
	require.NoError(t, store.Put(ctx, scanner.Artifact{ID: id}, oldSrc))
	require.NoError(t, store.Put(ctx, scanner.Artifact{ID: id}, newSrc))
	p, err := store.Get(ctx, id)
	require.NoError(t, err)
	data, _ := os.ReadFile(p)
	assert.Equal(t, `{"digest":"new"}`, string(data))
	assert.Equal(t, ".json", filepath.Ext(p), "extension kept for http.ServeFile content type")
	assert.Len(t, regularFiles(t, filepath.Join(base, "docker", "library_nginx", "latest")), 1)
}

// Upgrade: a directory written by an older release holds one file with the
// random temp basename. It stays readable.
func TestLocalCacheStore_Get_LegacySingleFile_Readable(t *testing.T) {
	store, base := newTestStore(t)
	dir := artifactDir(base)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "shieldoo-gate-pypi-123.tmp"), []byte("legacy"), 0o644))
	p, err := store.Get(context.Background(), "pypi:requests:2.31.0")
	require.NoError(t, err)
	data, _ := os.ReadFile(p)
	assert.Equal(t, "legacy", string(data))
}

// Upgrade: several legacy files in one directory are ambiguous; Get must not
// guess (miss -> re-fetch), and the next Put leaves only the new file while
// keeping subdirectories of longer IDs.
func TestLocalCacheStore_LegacyMultipleFiles_MissThenPutCleansUp(t *testing.T) {
	store, base := newTestStore(t)
	ctx := context.Background()
	dir := artifactDir(base)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "shieldoo-gate-pypi-1.tmp"), []byte("a"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "shieldoo-gate-pypi-2.tmp"), []byte("b"), 0o644))
	require.NoError(t, store.Put(ctx, scanner.Artifact{ID: "pypi:requests:2.31.0:requests-2.31.0.whl"}, writeTempFile(t, "wheel")))

	_, err := store.Get(ctx, "pypi:requests:2.31.0")
	assert.ErrorIs(t, err, cache.ErrNotFound)

	require.NoError(t, store.Put(ctx, scanner.Artifact{ID: "pypi:requests:2.31.0"}, writeTempFile(t, "fresh")))
	assert.Len(t, regularFiles(t, dir), 1)
	p, err := store.Get(ctx, "pypi:requests:2.31.0")
	require.NoError(t, err)
	data, _ := os.ReadFile(p)
	assert.Equal(t, "fresh", string(data))
	_, err = store.Get(ctx, "pypi:requests:2.31.0:requests-2.31.0.whl")
	assert.NoError(t, err, "nested longer ID must survive the cleanup")
}


var _ = local.NewLocalCacheStore
var _ = time.Now
