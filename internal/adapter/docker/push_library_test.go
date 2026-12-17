package docker_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/docker"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// libraryShadowNames are repository names a client resolves to a Docker Hub
// official image (docker.io/library/<x>). A push to any of them would shadow
// the upstream image (#421).
var libraryShadowNames = []string{
	"library/hello-world",
	"Library/hello-world",
	"library/team/app",
	"hello-world",
	"docker.io/library/hello-world",
	"index.docker.io/library/hello-world",
	"registry-1.docker.io/library/hello-world",
}

func TestRegistryResolver_IsPushAllowed_LibraryNamespace_Refused(t *testing.T) {
	r := docker.NewRegistryResolver(config.DockerUpstreamConfig{
		DefaultRegistry: "https://registry-1.docker.io",
		AllowedRegistries: []config.DockerRegistryEntry{
			{Host: "docker.io", URL: "https://registry-1.docker.io"},
			{Host: "index.docker.io", URL: "https://registry-1.docker.io"},
		},
		Push: config.DockerPushConfig{Enabled: true},
	})
	for _, name := range libraryShadowNames {
		assert.False(t, r.IsPushAllowed(name), name)
	}
	// A namespace that merely starts with "library" is not Docker Hub's library/.
	assert.True(t, r.IsPushAllowed("libraryteam/app"))
	assert.True(t, r.IsPushAllowed("myteam/library"))
}

// assertDenied checks a registry-spec DENIED 403.
func assertDenied(t *testing.T, w *httptest.ResponseRecorder, msg string) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, w.Code, msg)
	var body struct {
		Errors []struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		} `json:"errors"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), msg)
	require.Len(t, body.Errors, 1, msg)
	assert.Equal(t, "DENIED", body.Errors[0].Code, msg)
}

// Every push entry point refuses a library/ name with DENIED and stores nothing.
func TestDockerPush_LibraryNamespace_EveryEntryPointDenied(t *testing.T) {
	a, db, seen := setupTagListAdapter(t, true, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	digest := "sha256:" + strings.Repeat("a", 64)
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}`)

	for _, name := range []string{"library/hello-world", "Library/hello-world", "library/team/app"} {
		cases := []struct {
			label, method, path string
			body                []byte
		}{
			{"upload start", http.MethodPost, "/v2/" + name + "/blobs/uploads/", nil},
			{"monolithic upload", http.MethodPost, "/v2/" + name + "/blobs/uploads/?digest=" + digest, []byte("x")},
			{"cross-repo mount", http.MethodPost, "/v2/" + name + "/blobs/uploads/?mount=" + digest + "&from=myteam/app", nil},
			{"chunk", http.MethodPatch, "/v2/" + name + "/blobs/uploads/some-uuid", []byte("x")},
			{"upload complete", http.MethodPut, "/v2/" + name + "/blobs/uploads/some-uuid?digest=" + digest, []byte("x")},
			{"manifest put", http.MethodPut, "/v2/" + name + "/manifests/latest", manifest},
		}
		for _, c := range cases {
			var body *strings.Reader
			if c.body != nil {
				body = strings.NewReader(string(c.body))
			} else {
				body = strings.NewReader("")
			}
			req := httptest.NewRequest(c.method, c.path, body)
			w := httptest.NewRecorder()
			a.ServeHTTP(w, req)
			assertDenied(t, w, name+" "+c.label)
		}
	}
	assert.Empty(t, *seen, "a refused push never reaches upstream")
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM docker_repositories`).Scan(&n))
	assert.Zero(t, n, "a refused push creates no repository row")
}

// The other non-pushable names (bare, registry-prefixed) answer DENIED too.
func TestDockerPush_UpstreamNames_Denied(t *testing.T) {
	a := setupTestDockerWithPush(t)
	for _, name := range []string{"hello-world", "docker.io/library/hello-world", "index.docker.io/library/hello-world", "ghcr.io/user/app"} {
		req := httptest.NewRequest(http.MethodPost, "/v2/"+name+"/blobs/uploads/", nil)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		assertDenied(t, w, name)
	}
}

// An internal library/ repository left by a push before #421 is no longer
// served: manifest GET/HEAD, blob HEAD/GET and the tag list resolve upstream
// (Docker Hub), so the leftover row cannot shadow the official image.
func TestDockerServe_LegacyInternalLibraryRepo_ResolvesUpstream(t *testing.T) {
	a, db, seen := setupTagListAdapter(t, true, writeTagList("library/hello-world", "latest"))
	repo, err := docker.EnsureRepository(db, "", "library/hello-world", true)
	require.NoError(t, err)
	digest := "sha256:" + strings.Repeat("b", 64)
	require.NoError(t, docker.UpsertTag(db, repo.ID, "latest", digest, ""))
	require.NoError(t, docker.RecordBlobUpload(t.Context(), db, repo.ID, digest))

	paths := []struct{ method, path, upstream string }{
		{http.MethodGet, "/v2/library/hello-world/tags/list", "/v2/library/hello-world/tags/list"},
		{http.MethodHead, "/v2/library/hello-world/manifests/latest", "/v2/library/hello-world/manifests/latest"},
		{http.MethodGet, "/v2/library/hello-world/manifests/latest", "/v2/library/hello-world/manifests/latest"},
		{http.MethodHead, "/v2/library/hello-world/blobs/" + digest, "/v2/library/hello-world/blobs/" + digest},
		{http.MethodGet, "/v2/library/hello-world/blobs/" + digest, "/v2/library/hello-world/blobs/" + digest},
	}
	for _, p := range paths {
		*seen = nil
		req := httptest.NewRequest(p.method, p.path, nil)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		require.NotEmpty(t, *seen, "%s %s must resolve upstream", p.method, p.path)
		assert.Equal(t, p.upstream, (*seen)[0].path)
	}
}

// With push disabled every write answers the distribution-spec DENIED error,
// so `docker push` shows a readable message.
func TestDockerPush_PushDisabled_Denied(t *testing.T) {
	a, _, seen := setupTagListAdapter(t, false, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/v2/myteam/app/blobs/uploads/"},
		{http.MethodPatch, "/v2/myteam/app/blobs/uploads/some-uuid"},
		{http.MethodPut, "/v2/myteam/app/manifests/latest"},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader("x"))
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		assertDenied(t, w, c.method+" "+c.path)
		assert.Contains(t, w.Body.String(), "push is not enabled", c.method+" "+c.path)
	}
	assert.Empty(t, *seen)
}
