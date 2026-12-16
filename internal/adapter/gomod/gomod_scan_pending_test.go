package gomod_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/gomod"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// oneEntryCache is a cache holding a single artifact. The local store keys
// by path components and rejects module paths that contain a slash.
type oneEntryCache struct{ id, path string }

func (c *oneEntryCache) Get(_ context.Context, id string) (string, error) {
	if id == c.id {
		return c.path, nil
	}
	return "", cache.ErrNotFound
}
func (c *oneEntryCache) Put(context.Context, scanner.Artifact, string) error { return nil }
func (c *oneEntryCache) Delete(context.Context, string) error                { return nil }
func (c *oneEntryCache) List(context.Context, cache.CacheFilter) ([]string, error) {
	return nil, nil
}
func (c *oneEntryCache) Stats(context.Context) (cache.CacheStats, error) {
	return cache.CacheStats{}, nil
}

// cachedGoModule returns a go adapter whose cache already holds
// example.com/m@v1.0.0 with the given shared status.
func cachedGoModule(t *testing.T, status model.Status, reason string) *gomod.GoModAdapter {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("a cache hit must not reach upstream")
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(upstream.Close)
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	id := "go:example.com/m:v1.0.0"
	src := filepath.Join(t.TempDir(), "m.zip")
	require.NoError(t, os.WriteFile(src, []byte("zip"), 0o600))
	cacheStore := &oneEntryCache{id: id, path: src}
	now := time.Now().UTC()
	_, err = db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES (?, 'go', 'example.com/m', 'v1.0.0', '', '', 3, ?, ?, '')`, id, now, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason) VALUES (?, ?, ?)`, id, string(status), reason)
	require.NoError(t, err)

	eng := policy.NewEngine(policy.EngineConfig{RetryAfter: 30 * time.Second}, db)
	return gomod.NewGoModAdapter(db, cacheStore, scanner.NewEngine(nil, time.Second, 0), eng, config.UpstreamSet{Default: upstream.URL})
}

func TestGoModAdapter_CachedScanPending_Returns503WithRetryAfter(t *testing.T) {
	a := cachedGoModule(t, model.StatusPendingScan, model.ScanUnavailableReason)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/example.com/m/@v/v1.0.0.zip", nil))
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.NotEmpty(t, w.Header().Get("Retry-After"))
}

func TestGoModAdapter_CachedSoftQuarantine_Returns410(t *testing.T) {
	a := cachedGoModule(t, model.StatusQuarantined, model.SoftReason("verdict MALICIOUS meets block threshold"))
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/example.com/m/@v/v1.0.0.zip", nil))
	assert.Equal(t, http.StatusGone, w.Code)
	assert.Empty(t, w.Header().Get("Retry-After"))
}
