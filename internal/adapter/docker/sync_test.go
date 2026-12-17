package docker_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/docker"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

func TestSyncService_StartsAndStops(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)

	cfg := config.DockerSyncConfig{
		Enabled:        true,
		Interval:       "100ms",
		RescanInterval: "10s",
		MaxConcurrent:  2,
	}

	resolver := docker.NewRegistryResolver(config.DockerUpstreamConfig{})
	svc := docker.NewSyncService(db, nil, nil, nil, resolver, cfg)
	ctx, cancel := context.WithCancel(context.Background())

	go svc.Start(ctx)
	time.Sleep(200 * time.Millisecond)
	cancel()
	// Should not panic or deadlock.
}

func TestSyncService_StartsAndStops_DefaultInterval(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)

	cfg := config.DockerSyncConfig{
		Enabled:        true,
		Interval:       "invalid",
		RescanInterval: "10s",
		MaxConcurrent:  0, // should default to 3
	}

	resolver := docker.NewRegistryResolver(config.DockerUpstreamConfig{})
	svc := docker.NewSyncService(db, nil, nil, nil, resolver, cfg)
	ctx, cancel := context.WithCancel(context.Background())

	go svc.Start(ctx)
	time.Sleep(50 * time.Millisecond)
	cancel()
}

func TestListSyncableRepos_FiltersCorrectly(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	// Create upstream repo (sync_enabled=true by default for non-internal)
	_, err = docker.EnsureRepository(db, "docker.io", "library/nginx", false)
	require.NoError(t, err)

	// Create internal repo (sync_enabled=false for internal)
	_, err = docker.EnsureRepository(db, "", "myteam/myapp", true)
	require.NoError(t, err)

	repos, err := docker.ListSyncableRepos(db)
	require.NoError(t, err)
	assert.Len(t, repos, 1)
	assert.Equal(t, "library/nginx", repos[0].Name)
}

func TestSyncService_SyncRepository_DetectsChange(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)

	// Create mock upstream that returns a known manifest.
	newManifest := []byte(`{"schemaVersion":2,"config":{"digest":"sha256:newdigest"}}`)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
		w.WriteHeader(http.StatusOK)
		w.Write(newManifest)
	}))
	defer ts.Close()

	dockerCfg := config.DockerUpstreamConfig{
		DefaultRegistry: ts.URL,
	}
	resolver := docker.NewRegistryResolver(dockerCfg)

	repo, err := docker.EnsureRepository(db, "docker.io", "library/nginx", false)
	require.NoError(t, err)
	err = docker.UpsertTag(db, repo.ID, "latest", "sha256:olddigest", "")
	require.NoError(t, err)

	scanEngine := scanner.NewEngine(nil, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, db)

	cfg := config.DockerSyncConfig{
		Enabled:        true,
		Interval:       "200ms",
		RescanInterval: "1s",
		MaxConcurrent:  1,
	}

	svc := docker.NewSyncService(db, nil, scanEngine, policyEngine, resolver, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	go svc.Start(ctx)
	time.Sleep(500 * time.Millisecond)
	cancel()

	// Allow goroutines to finish.
	time.Sleep(100 * time.Millisecond)

	// The tag should now have the new digest.
	tags, err := docker.ListTags(db, repo.ID)
	require.NoError(t, err)
	require.Len(t, tags, 1)

	h := sha256.Sum256(newManifest)
	expectedDigest := "sha256:" + hex.EncodeToString(h[:])
	assert.Equal(t, expectedDigest, tags[0].ManifestDigest)
}

func TestSyncService_SyncRepository_NoChange_SkipsRescan(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)

	// The manifest that upstream returns.
	manifest := []byte(`{"schemaVersion":2,"config":{"digest":"sha256:samedigest"}}`)
	h := sha256.Sum256(manifest)
	currentDigest := "sha256:" + hex.EncodeToString(h[:])

	var requestCount int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&requestCount, 1)
		w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
		w.WriteHeader(http.StatusOK)
		w.Write(manifest)
	}))
	defer ts.Close()

	dockerCfg := config.DockerUpstreamConfig{
		DefaultRegistry: ts.URL,
	}
	resolver := docker.NewRegistryResolver(dockerCfg)

	repo, err := docker.EnsureRepository(db, "docker.io", "library/nginx", false)
	require.NoError(t, err)
	err = docker.UpsertTag(db, repo.ID, "latest", currentDigest, "")
	require.NoError(t, err)

	scanEngine := scanner.NewEngine(nil, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, db)

	cfg := config.DockerSyncConfig{
		Enabled:        true,
		Interval:       "200ms",
		RescanInterval: "1h", // Long rescan interval — should skip.
		MaxConcurrent:  1,
	}

	svc := docker.NewSyncService(db, nil, scanEngine, policyEngine, resolver, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go svc.Start(ctx)
	time.Sleep(400 * time.Millisecond)
	cancel()
	time.Sleep(100 * time.Millisecond)

	// The upstream was contacted to fetch the manifest.
	assert.GreaterOrEqual(t, atomic.LoadInt64(&requestCount), int64(1))

	// Tag digest should remain unchanged.
	tags, err := docker.ListTags(db, repo.ID)
	require.NoError(t, err)
	require.Len(t, tags, 1)
	assert.Equal(t, currentDigest, tags[0].ManifestDigest)
}

func TestSyncService_SyncRepository_Upstream404_DisablesSync(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	dockerCfg := config.DockerUpstreamConfig{
		DefaultRegistry: ts.URL,
	}
	resolver := docker.NewRegistryResolver(dockerCfg)

	repo, err := docker.EnsureRepository(db, "docker.io", "library/nginx", false)
	require.NoError(t, err)
	err = docker.UpsertTag(db, repo.ID, "latest", "sha256:abc123", "")
	require.NoError(t, err)

	// Verify sync is enabled before.
	repos, err := docker.ListSyncableRepos(db)
	require.NoError(t, err)
	assert.Len(t, repos, 1)

	scanEngine := scanner.NewEngine(nil, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, db)

	cfg := config.DockerSyncConfig{
		Enabled:        true,
		Interval:       "200ms",
		RescanInterval: "10s",
		MaxConcurrent:  1,
	}

	svc := docker.NewSyncService(db, nil, scanEngine, policyEngine, resolver, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go svc.Start(ctx)
	time.Sleep(400 * time.Millisecond)
	cancel()
	time.Sleep(100 * time.Millisecond)

	// After 404, sync should be disabled.
	repos, err = docker.ListSyncableRepos(db)
	require.NoError(t, err)
	assert.Len(t, repos, 0, "sync should be disabled after 404")
}

func TestSyncService_SyncRepository_Upstream429_SkipsTag(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer ts.Close()

	dockerCfg := config.DockerUpstreamConfig{
		DefaultRegistry: ts.URL,
	}
	resolver := docker.NewRegistryResolver(dockerCfg)

	repo, err := docker.EnsureRepository(db, "docker.io", "library/nginx", false)
	require.NoError(t, err)
	err = docker.UpsertTag(db, repo.ID, "latest", "sha256:abc123", "")
	require.NoError(t, err)

	scanEngine := scanner.NewEngine(nil, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, db)

	cfg := config.DockerSyncConfig{
		Enabled:        true,
		Interval:       "200ms",
		RescanInterval: "10s",
		MaxConcurrent:  1,
	}

	svc := docker.NewSyncService(db, nil, scanEngine, policyEngine, resolver, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go svc.Start(ctx)
	time.Sleep(400 * time.Millisecond)
	cancel()
	time.Sleep(100 * time.Millisecond)

	// Sync should still be enabled (429 does not disable).
	repos, err := docker.ListSyncableRepos(db)
	require.NoError(t, err)
	assert.Len(t, repos, 1, "sync should still be enabled after 429")
}

func TestSyncService_SyncRepository_UpstreamUnreachable_SkipsRepo(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)

	// Use an unreachable URL.
	dockerCfg := config.DockerUpstreamConfig{
		DefaultRegistry: "http://127.0.0.1:1", // Unreachable port.
	}
	resolver := docker.NewRegistryResolver(dockerCfg)

	repo, err := docker.EnsureRepository(db, "docker.io", "library/nginx", false)
	require.NoError(t, err)
	err = docker.UpsertTag(db, repo.ID, "latest", "sha256:abc123", "")
	require.NoError(t, err)

	scanEngine := scanner.NewEngine(nil, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, db)

	cfg := config.DockerSyncConfig{
		Enabled:        true,
		Interval:       "200ms",
		RescanInterval: "10s",
		MaxConcurrent:  1,
	}

	svc := docker.NewSyncService(db, nil, scanEngine, policyEngine, resolver, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go svc.Start(ctx)
	time.Sleep(400 * time.Millisecond)
	cancel()
	time.Sleep(100 * time.Millisecond)

	// Sync should still be enabled (unreachable does not disable).
	repos, err := docker.ListSyncableRepos(db)
	require.NoError(t, err)
	assert.Len(t, repos, 1, "sync should still be enabled after unreachable upstream")
}

func TestDisableSync_SetsSyncEnabledFalse(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	repo, err := docker.EnsureRepository(db, "docker.io", "library/nginx", false)
	require.NoError(t, err)
	assert.True(t, repo.SyncEnabled)

	docker.DisableSync(db, repo.ID)

	repos, err := docker.ListSyncableRepos(db)
	require.NoError(t, err)
	assert.Len(t, repos, 0)
}

func TestParseRetryAfter_Seconds(t *testing.T) {
	d := docker.ParseRetryAfter("120")
	assert.Equal(t, 120*time.Second, d)
}

func TestParseRetryAfter_Empty(t *testing.T) {
	d := docker.ParseRetryAfter("")
	assert.Equal(t, 30*time.Second, d)
}

func TestParseRetryAfter_Invalid(t *testing.T) {
	d := docker.ParseRetryAfter("not-a-number")
	assert.Equal(t, 30*time.Second, d)
}

func TestSyncService_RescanInterval_Elapsed_TriggersRescan(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)

	// Manifest that upstream returns (same as what's stored).
	manifest := []byte(`{"schemaVersion":2,"same":true}`)
	h := sha256.Sum256(manifest)
	currentDigest := "sha256:" + hex.EncodeToString(h[:])

	var scanCalled int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&scanCalled, 1)
		w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
		w.WriteHeader(http.StatusOK)
		w.Write(manifest)
	}))
	defer ts.Close()

	dockerCfg := config.DockerUpstreamConfig{
		DefaultRegistry: ts.URL,
	}
	resolver := docker.NewRegistryResolver(dockerCfg)

	repo, err := docker.EnsureRepository(db, "docker.io", "library/nginx", false)
	require.NoError(t, err)

	err = docker.UpsertTag(db, repo.ID, "latest", currentDigest, "")
	require.NoError(t, err)

	// Backdate the updated_at to make it past rescan interval.
	_, err = db.Exec("UPDATE docker_tags SET updated_at = ? WHERE repo_id = ? AND tag = ?",
		time.Now().UTC().Add(-2*time.Hour), repo.ID, "latest")
	require.NoError(t, err)

	scanEngine := scanner.NewEngine(nil, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, db)

	cfg := config.DockerSyncConfig{
		Enabled:        true,
		Interval:       "200ms",
		RescanInterval: "1s", // 1s rescan, but updated_at is 2h ago.
		MaxConcurrent:  1,
	}

	svc := docker.NewSyncService(db, nil, scanEngine, policyEngine, resolver, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go svc.Start(ctx)
	time.Sleep(400 * time.Millisecond)
	cancel()
	time.Sleep(100 * time.Millisecond)

	assert.Greater(t, atomic.LoadInt64(&scanCalled), int64(0), "upstream should have been contacted for rescan")

	// Since the digest didn't change, the tag should keep same digest.
	tags, err := docker.ListTags(db, repo.ID)
	require.NoError(t, err)
	require.Len(t, tags, 1)
	assert.Equal(t, currentDigest, tags[0].ManifestDigest)
}

func TestSyncService_MultipleRepos_ConcurrentSync(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)

	manifest := []byte(`{"schemaVersion":2}`)
	var requestCount int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&requestCount, 1)
		w.WriteHeader(http.StatusOK)
		w.Write(manifest)
	}))
	defer ts.Close()

	dockerCfg := config.DockerUpstreamConfig{
		DefaultRegistry: ts.URL,
	}
	resolver := docker.NewRegistryResolver(dockerCfg)

	// Create two repos.
	for _, name := range []string{"library/nginx", "library/alpine"} {
		repo, err := docker.EnsureRepository(db, "docker.io", name, false)
		require.NoError(t, err)
		err = docker.UpsertTag(db, repo.ID, "latest", "sha256:old", "")
		require.NoError(t, err)
	}

	scanEngine := scanner.NewEngine(nil, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, db)

	cfg := config.DockerSyncConfig{
		Enabled:        true,
		Interval:       "200ms",
		RescanInterval: "10s",
		MaxConcurrent:  2,
	}

	svc := docker.NewSyncService(db, nil, scanEngine, policyEngine, resolver, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	go svc.Start(ctx)
	time.Sleep(400 * time.Millisecond)
	cancel()
	time.Sleep(100 * time.Millisecond)

	// Both repos should have been synced (manifests fetched for each tag).
	assert.GreaterOrEqual(t, atomic.LoadInt64(&requestCount), int64(2),
		fmt.Sprintf("expected at least 2 requests, got %d", atomic.LoadInt64(&requestCount)))
}

// --- Fail-closed scanner error tests ---

func TestSyncService_RequiredScannerError_DoesNotPersistClean(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	manifest := []byte(`{"schemaVersion":2,"config":{"digest":"sha256:newdigest"}}`)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(manifest)
	}))
	defer ts.Close()

	repo, err := docker.EnsureRepository(db, "docker.io", "library/nginx", false)
	require.NoError(t, err)
	require.NoError(t, docker.UpsertTag(db, repo.ID, "latest", "sha256:old", ""))

	required := &dockerTestScanner{
		name:       "guarddog",
		ecosystems: []scanner.Ecosystem{scanner.EcosystemDocker},
		scanFn: func(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{}, scanner.NewScanError(scanner.ErrKindRetryable, errors.New("bridge down"))
		},
	}
	criticality := map[string]scanner.Criticality{"guarddog": scanner.CriticalityRequired}
	scanEngine := scanner.NewEngine([]scanner.Scanner{required}, time.Second, 0, scanner.WithRetry(1, time.Millisecond), scanner.WithCriticality(criticality))
	policyEngine := policy.NewEngine(policy.EngineConfig{OnScanError: policy.ScanErrorModeQuarantine, ScannerCriticality: criticality}, db)

	resolver := docker.NewRegistryResolver(config.DockerUpstreamConfig{DefaultRegistry: ts.URL})
	svc := docker.NewSyncService(db, nil, scanEngine, policyEngine, resolver, config.DockerSyncConfig{Enabled: true, Interval: "100ms", MaxConcurrent: 1})

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	go svc.Start(ctx)
	<-ctx.Done()

	var cleanCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM artifact_status WHERE status = 'CLEAN'`).Scan(&cleanCount))
	assert.Equal(t, 0, cleanCount)
	// The poller may run more than once in the window; each genuine attempt
	// against an unavailable required scanner must audit (never silent).
	var auditCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE event_type = 'SCAN_UNAVAILABLE'`).Scan(&auditCount))
	assert.GreaterOrEqual(t, auditCount, 1)
}

func TestSyncService_ActionBlock_DoesNotPersistClean(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	manifest := []byte(`{"schemaVersion":2,"config":{"digest":"sha256:newdigest"}}`)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(manifest)
	}))
	defer ts.Close()

	repo, err := docker.EnsureRepository(db, "docker.io", "library/nginx", false)
	require.NoError(t, err)
	require.NoError(t, docker.UpsertTag(db, repo.ID, "latest", "sha256:old", ""))

	required := &dockerTestScanner{
		name:       "guarddog",
		ecosystems: []scanner.Ecosystem{scanner.EcosystemDocker},
		scanFn: func(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{}, scanner.NewScanError(scanner.ErrKindRetryable, errors.New("bridge down"))
		},
	}
	criticality := map[string]scanner.Criticality{"guarddog": scanner.CriticalityRequired}
	scanEngine := scanner.NewEngine([]scanner.Scanner{required}, time.Second, 0, scanner.WithRetry(1, time.Millisecond), scanner.WithCriticality(criticality))
	policyEngine := policy.NewEngine(policy.EngineConfig{OnScanError: policy.ScanErrorModeBlock, ScannerCriticality: criticality}, db)

	resolver := docker.NewRegistryResolver(config.DockerUpstreamConfig{DefaultRegistry: ts.URL})
	svc := docker.NewSyncService(db, nil, scanEngine, policyEngine, resolver, config.DockerSyncConfig{Enabled: true, Interval: "100ms", MaxConcurrent: 1})

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	go svc.Start(ctx)
	<-ctx.Done()

	var cleanCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM artifact_status WHERE status = 'CLEAN'`).Scan(&cleanCount))
	assert.Equal(t, 0, cleanCount)
	// The poller may run more than once in the window; each genuine attempt
	// against an unavailable required scanner must audit (never silent).
	var auditCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE event_type = 'SCAN_UNAVAILABLE'`).Scan(&auditCount))
	assert.GreaterOrEqual(t, auditCount, 1)
}

// blockingPutCache delays every Put until release is closed, so a test can
// observe the window between the sync's DB write and its cache write (#416).
type blockingPutCache struct {
	cache.CacheStore
	inPut   chan struct{}
	release chan struct{}
}

func (b *blockingPutCache) Put(ctx context.Context, a scanner.Artifact, p string) error {
	close(b.inPut)
	<-b.release
	return b.CacheStore.Put(ctx, a, p)
}

// A tag move by sync and a concurrent cache-hit GET must not produce an
// integrity quarantine: the GET sees the new DB sha256 with the old cached
// manifest, waits for the sync's artifact lock, re-reads the cache and serves
// the new manifest (#416).
func TestSyncService_TagMoveConcurrentCacheHit_NoIntegrityQuarantine(t *testing.T) {
	oldManifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"digest":"sha256:old"}}`)
	newManifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"digest":"sha256:new"}}`)
	a, upstream, db, store := setupTestDocker(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
		_, _ = w.Write(newManifest)
	})

	db.SetMaxOpenConns(1) // ":memory:" is per connection; the GET and the sync run concurrently
	repo, artifactID := seedCachedNginxLatest(t, db, store, oldManifest)

	blocking := &blockingPutCache{CacheStore: store, inPut: make(chan struct{}), release: make(chan struct{})}
	svc := docker.NewSyncService(db, blocking, scanner.NewEngine(nil, 30*time.Second, 0),
		policy.NewEngine(policy.EngineConfig{BlockIfVerdict: scanner.VerdictMalicious, QuarantineIfVerdict: scanner.VerdictSuspicious}, db),
		docker.NewRegistryResolver(config.DockerUpstreamConfig{DefaultRegistry: upstream.URL}),
		config.DockerSyncConfig{Enabled: true, RescanInterval: "24h", MaxConcurrent: 1})

	syncDone := make(chan struct{})
	go func() { defer close(syncDone); svc.SyncRepositoryByID(context.Background(), repo.ID) }()
	select {
	case <-blocking.inPut: // DB holds the new sha256, the cache the old manifest
	case <-time.After(10 * time.Second):
		t.Fatal("sync never reached cache.Put")
	}

	w := httptest.NewRecorder()
	getDone := make(chan struct{})
	go func() {
		defer close(getDone)
		a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v2/library/nginx/manifests/latest", nil))
	}()
	select {
	case <-getDone: // without the lock the GET finishes (and quarantines) here
	case <-time.After(300 * time.Millisecond):
	}
	close(blocking.release)
	<-syncDone
	<-getDone

	var status, reason string
	require.NoError(t, db.QueryRow(`SELECT status, quarantine_reason FROM artifact_status WHERE artifact_id = ?`, artifactID).Scan(&status, &reason))
	assert.Equal(t, "CLEAN", status, "a tag move racing a cache hit must not quarantine (reason %q)", reason)
	assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, string(newManifest), w.Body.String())
}

// seedCachedNginxLatest stores manifest as the cached, clean docker.io/library/nginx:latest
// with its tag, and returns the repository and the artifact id.
func seedCachedNginxLatest(t *testing.T, db *config.GateDB, store cache.CacheStore, manifest []byte) (*docker.DockerRepository, string) {
	t.Helper()
	repo, err := docker.EnsureRepository(db, "docker.io", "library/nginx", false)
	require.NoError(t, err)
	safe := docker.MakeSafeName("docker.io", "library/nginx")
	artifactID := "docker:" + safe + ":latest"
	sum := sha256.Sum256(manifest)
	tmp := filepath.Join(t.TempDir(), "m.json")
	require.NoError(t, os.WriteFile(tmp, manifest, 0o644))
	require.NoError(t, store.Put(context.Background(), scanner.Artifact{ID: artifactID, Ecosystem: scanner.EcosystemDocker,
		Name: safe, Version: "latest"}, tmp))
	now := time.Now().UTC()
	_, err = db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES (?, 'docker', ?, 'latest', '', ?, ?, ?, ?, '')`,
		artifactID, safe, hex.EncodeToString(sum[:]), len(manifest), now, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason) VALUES (?, 'CLEAN', '')`, artifactID)
	require.NoError(t, err)
	require.NoError(t, docker.UpsertTag(db, repo.ID, "latest", "sha256:"+hex.EncodeToString(sum[:]), artifactID))
	return repo, artifactID
}

// A sync that quarantines the tag's new digest drops the previous digest's
// cached manifest, so the row's new sha256 never meets it: after a release
// the next pull re-fetches instead of ending in an integrity quarantine (#416).
func TestSyncService_TagMoveQuarantined_DropsStaleCachedManifest(t *testing.T) {
	newManifest := []byte(`{"schemaVersion":2,"config":{"digest":"sha256:suspicious"}}`)
	_, upstream, db, store := setupTestDocker(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
		_, _ = w.Write(newManifest)
	})
	repo, artifactID := seedCachedNginxLatest(t, db, store, []byte(`{"schemaVersion":2,"config":{"digest":"sha256:old"}}`))

	flagger := &dockerTestScanner{
		name:       "flagger",
		ecosystems: []scanner.Ecosystem{scanner.EcosystemDocker},
		scanFn: func(context.Context, scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{ScannerID: "flagger", Verdict: scanner.VerdictSuspicious, Confidence: 1.0}, nil
		},
	}
	svc := docker.NewSyncService(db, store, scanner.NewEngine([]scanner.Scanner{flagger}, 30*time.Second, 0),
		policy.NewEngine(policy.EngineConfig{BlockIfVerdict: scanner.VerdictMalicious, QuarantineIfVerdict: scanner.VerdictSuspicious}, db),
		docker.NewRegistryResolver(config.DockerUpstreamConfig{DefaultRegistry: upstream.URL}),
		config.DockerSyncConfig{Enabled: true, RescanInterval: "24h", MaxConcurrent: 1})
	svc.SyncRepositoryByID(context.Background(), repo.ID)

	var status string
	require.NoError(t, db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = ?`, artifactID).Scan(&status))
	assert.Equal(t, "QUARANTINED", status)
	_, err := store.Get(context.Background(), artifactID)
	assert.ErrorIs(t, err, cache.ErrNotFound, "the previous digest's manifest must not stay cached under the quarantined row")
}

// failingPutCache fails every Put, like an unreachable object store.
type failingPutCache struct{ cache.CacheStore }

func (failingPutCache) Put(context.Context, scanner.Artifact, string) error {
	return errors.New("object store unavailable")
}

// A tag move whose cache write fails must leave a cache miss, never the old
// manifest next to the new DB sha256 (which a cache hit would turn into an
// irreversible integrity quarantine) (#416).
func TestSyncService_TagMoveCachePutFails_LeavesCacheMissNotStaleManifest(t *testing.T) {
	newManifest := []byte(`{"schemaVersion":2,"config":{"digest":"sha256:moved"}}`)
	a, upstream, db, store := setupTestDocker(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
		_, _ = w.Write(newManifest)
	})
	repo, artifactID := seedCachedNginxLatest(t, db, store, []byte(`{"schemaVersion":2,"config":{"digest":"sha256:old"}}`))

	svc := docker.NewSyncService(db, failingPutCache{store}, scanner.NewEngine(nil, 30*time.Second, 0),
		policy.NewEngine(policy.EngineConfig{BlockIfVerdict: scanner.VerdictMalicious, QuarantineIfVerdict: scanner.VerdictSuspicious}, db),
		docker.NewRegistryResolver(config.DockerUpstreamConfig{DefaultRegistry: upstream.URL}),
		config.DockerSyncConfig{Enabled: true, RescanInterval: "24h", MaxConcurrent: 1})
	svc.SyncRepositoryByID(context.Background(), repo.ID)

	_, err := store.Get(context.Background(), artifactID)
	assert.ErrorIs(t, err, cache.ErrNotFound, "the previous manifest must not stay cached under the moved tag")

	// A pull after the failed write is no integrity violation.
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v2/library/nginx/manifests/latest", nil))
	var status string
	require.NoError(t, db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = ?`, artifactID).Scan(&status))
	assert.Equal(t, "CLEAN", status)
}
