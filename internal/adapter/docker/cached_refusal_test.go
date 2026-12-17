package docker_test

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/adaptertest"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/docker"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// TestDockerAdapter_RefusedCachedManifest_WritesBlockedAudit pins #420 (and
// #418 for a NULL reason): every refused pull-through manifest cache hit,
// pre-lock and post-lock, writes exactly one BLOCKED audit row.
func TestDockerAdapter_RefusedCachedManifest_WritesBlockedAudit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(upstream.Close)
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	store, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)
	c := &adaptertest.MissOnceCache{CacheStore: store}
	eng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict: scanner.VerdictMalicious, QuarantineIfVerdict: scanner.VerdictSuspicious,
		MinimumConfidence: 0.7, OnScanError: policy.ScanErrorModeQuarantine,
	}, db)
	a := docker.NewDockerAdapter(db, c, store, scanner.NewEngine(nil, 30*time.Second, 0), eng,
		config.DockerUpstreamConfig{DefaultRegistry: upstream.URL})

	const id = "docker:_pull_docker.io_slibrary_salpine:3.20"
	manifest := `{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json"}`
	tmp := filepath.Join(t.TempDir(), "manifest.json")
	require.NoError(t, os.WriteFile(tmp, []byte(manifest), 0o600))
	require.NoError(t, store.Put(t.Context(), scanner.Artifact{
		ID: id, Ecosystem: scanner.EcosystemDocker, Name: "_pull_docker.io_slibrary_salpine", Version: "3.20",
	}, tmp))
	sum := sha256.Sum256([]byte(manifest))
	now := time.Now().UTC()
	_, err = db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES (?, 'docker', 'library/alpine', '3.20', '', ?, ?, ?, ?, ?)`, id, hex.EncodeToString(sum[:]), len(manifest), now, now, tmp)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason) VALUES (?, 'CLEAN', '')`, id)
	require.NoError(t, err)

	adaptertest.RunRefusedCacheHitAudit(t, db, a, "/v2/library/alpine/manifests/3.20", c, http.StatusForbidden)
}
