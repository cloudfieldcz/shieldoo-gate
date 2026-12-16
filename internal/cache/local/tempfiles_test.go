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

func artifactDir(base string) string { return filepath.Join(base, "pypi", "requests", "2.31.0") }

func regularFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestLocalCacheStore_Get_OnlyTempFile_ReturnsNotFound(t *testing.T) {
	store, base := newTestStore(t)
	dir := artifactDir(base)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".tmp-123"), []byte("PA"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".blob-tmp-9"), []byte("PA"), 0o644))
	_, err := store.Get(context.Background(), "pypi:requests:2.31.0")
	assert.ErrorIs(t, err, cache.ErrNotFound)
}

func TestLocalCacheStore_Get_FinalAndTempFile_ReturnsFinal(t *testing.T) {
	store, base := newTestStore(t)
	ctx := context.Background()
	require.NoError(t, store.Put(ctx, scanner.Artifact{ID: "pypi:requests:2.31.0"}, writeTempFile(t, "FULL")))
	require.NoError(t, os.WriteFile(filepath.Join(artifactDir(base), ".tmp-000"), []byte("PA"), 0o644))
	p, err := store.Get(ctx, "pypi:requests:2.31.0")
	require.NoError(t, err)
	data, err := os.ReadFile(p)
	require.NoError(t, err)
	assert.Equal(t, "FULL", string(data))
}

func TestLocalCacheStore_RemoveStaleTemps_RemovesOnlyOldTemps(t *testing.T) {
	store, base := newTestStore(t)
	dir := artifactDir(base)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	old := time.Now().Add(-2 * time.Hour)
	for _, n := range []string{".tmp-old", ".blob-tmp-old"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o644))
		require.NoError(t, os.Chtimes(filepath.Join(dir, n), old, old))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".tmp-fresh"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "artifact"), []byte("x"), 0o644))
	require.NoError(t, os.Chtimes(filepath.Join(dir, "artifact"), old, old))

	removed, err := store.RemoveStaleTemps(time.Hour)
	require.NoError(t, err)
	assert.Equal(t, 2, removed)
	assert.ElementsMatch(t, []string{".tmp-fresh", "artifact"}, regularFiles(t, dir))
}

var _ = local.NewLocalCacheStore
