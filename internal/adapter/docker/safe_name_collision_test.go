package docker_test

import (
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// PoC for #415: docker.io/team_a/app and docker.io/team/a_app must not share
// an artifact id. With the legacy safe name ('/' -> '_') a pull of
// team/a_app was served team_a/app's cached manifest (cache confusion) and
// shared its artifact_status (a quarantine of one blocked or was lifted by
// the other).
func TestMakeSafeName_UnderscoreSlashLookalikes_DoNotShareCacheOrStatus(t *testing.T) {
	assert.NotEqual(t, docker.MakeSafeName("docker.io", "team_a/app"), docker.MakeSafeName("docker.io", "team/a_app"))
	for _, status := range []string{"CLEAN", "QUARANTINED"} {
		t.Run(status, func(t *testing.T) { assertLookalikeIsolated(t, status) })
	}
}

func assertLookalikeIsolated(t *testing.T, seeded string) {
	var upstreamCalls atomic.Int32
	a, _, db, store := setupTestDocker(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		http.Error(w, "not found", http.StatusNotFound)
	})

	// team_a/app:latest is cached with the seeded status.
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"digest":"sha256:teama"}}`)
	safe := docker.MakeSafeName("docker.io", "team_a/app")
	id := "docker:" + safe + ":latest"
	tmp := filepath.Join(t.TempDir(), "m.json")
	require.NoError(t, os.WriteFile(tmp, manifest, 0o644))
	require.NoError(t, store.Put(t.Context(), scanner.Artifact{ID: id, Ecosystem: scanner.EcosystemDocker, Name: safe, Version: "latest"}, tmp))
	sum := sha256.Sum256(manifest)
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES (?, 'docker', ?, 'latest', '', ?, ?, ?, ?, '')`, id, safe, hex.EncodeToString(sum[:]), len(manifest), now, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES (?, ?, 'suspicious', ?)`, id, seeded, now)
	require.NoError(t, err)

	// A pull of the look-alike team/a_app must neither be served team_a/app's
	// manifest nor be refused by team_a/app's quarantine: it is a cache miss
	// that goes upstream.
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v2/team/a_app/manifests/latest", nil))
	assert.NotContains(t, w.Body.String(), "sha256:teama", "team/a_app was served team_a/app's cached manifest")
	assert.NotContains(t, w.Body.String(), "quarantined", "team/a_app was refused by team_a/app's quarantine")
	assert.Positive(t, upstreamCalls.Load(), "team/a_app must be a cache miss")

	// team_a/app's status is untouched.
	var status string
	require.NoError(t, db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = ?`, id).Scan(&status))
	assert.Equal(t, seeded, status)
}
