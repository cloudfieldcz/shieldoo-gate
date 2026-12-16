package docker_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/docker"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// pushWithUpstream has push enabled and a real in-memory OCI registry as
// upstream holding org/image:1.0 (a Docker Hub-like "org/" name that is also a
// push-allowed internal name).
func pushWithUpstream(t *testing.T) (*docker.DockerAdapter, *config.GateDB, string) {
	t.Helper()
	reg := httptest.NewServer(registry.New())
	t.Cleanup(reg.Close)
	host := strings.TrimPrefix(reg.URL, "http://")
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	require.NoError(t, crane.Push(img, host+"/org/image:1.0"))
	layers, err := img.Layers()
	require.NoError(t, err)
	layer, err := layers[0].Digest()
	require.NoError(t, err)

	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)
	clean := &dockerTestScanner{
		name:       "cleaner",
		ecosystems: []scanner.Ecosystem{scanner.EcosystemDocker},
		scanFn: func(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{ScannerID: "cleaner", Verdict: scanner.VerdictClean, Confidence: 1.0}, nil
		},
	}
	scanEngine := scanner.NewEngine([]scanner.Scanner{clean}, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{BlockIfVerdict: scanner.VerdictMalicious, QuarantineIfVerdict: scanner.VerdictSuspicious, MinimumConfidence: 0.7}, db)
	blobBackend, err := local.NewLocalCacheStore(t.TempDir(), 0)
	require.NoError(t, err)
	cfg := config.DockerUpstreamConfig{DefaultRegistry: reg.URL, Push: config.DockerPushConfig{Enabled: true}}
	a := docker.NewDockerAdapterWithPush(db, cacheStore, scanEngine, policyEngine, cfg, docker.NewBlobStore(blobBackend, "docker-push"))
	return a, db, layer.String()
}

func serveRaw(a *docker.DockerAdapter, method, path string, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	return w
}

// A pre-#414 gate created an internal repository row on every manifest GET of
// a push-allowed name. Such a row without tags, uploads or blob refs is not a
// known internal repository: pulls still go upstream.
func TestDockerPhantomInternalRepo_NoContent_FallsThroughToUpstream(t *testing.T) {
	a, db, layer := pushWithUpstream(t)
	_, err := docker.EnsureRepository(db, "", "org/image", true)
	require.NoError(t, err)

	assert.Equal(t, http.StatusOK, serveRaw(a, http.MethodHead, "/v2/org/image/manifests/1.0", "").Code)
	assert.Equal(t, http.StatusOK, serveRaw(a, http.MethodGet, "/v2/org/image/manifests/1.0", "").Code)
	assert.Equal(t, http.StatusOK, serveRaw(a, http.MethodGet, "/v2/org/image/blobs/"+layer, "").Code)
}

// A rejected manifest PUT must not leave a phantom internal repository row.
func TestDockerPushManifestPut_RejectedForUnknownBlobs_CreatesNoRepoRow(t *testing.T) {
	a, db, layer := pushWithUpstream(t)
	w := serveRaw(a, http.MethodPut, "/v2/org/image/manifests/9.9", string(imageManifest(layer)))
	require.Equal(t, http.StatusBadRequest, w.Code)
	_, err := docker.GetRepository(db, "", "org/image")
	assert.Error(t, err, "no internal repository row")
	assert.Equal(t, http.StatusOK, serveRaw(a, http.MethodGet, "/v2/org/image/manifests/1.0", "").Code)
}

// Once something is pushed, the internal repository shadows the upstream
// org/image (documented): an unknown tag is 404, not an upstream pull.
func TestDockerPushedRepo_ShadowsUpstreamName(t *testing.T) {
	a, _, _ := pushWithUpstream(t)
	require.Equal(t, http.StatusCreated, serveRaw(a, http.MethodPut, "/v2/org/image/manifests/mine", `{"schemaVersion":2}`).Code)
	assert.Equal(t, http.StatusNotFound, serveRaw(a, http.MethodGet, "/v2/org/image/manifests/1.0", "").Code)
}
