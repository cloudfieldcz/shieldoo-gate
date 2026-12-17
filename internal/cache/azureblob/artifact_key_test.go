package azureblob

import (
	"testing"

	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Put must write every artifact under the key prefix Get/Delete derive from
// the artifact ID alone, otherwise the artifact is cached but never hit.
// Maven ids carry a colon inside the coordinate name
// (maven:group:artifact:version, Name "group:artifact"), which made Put and
// Get disagree (#402).
func TestArtifactObjectKey_UnderGetPrefix_MatchesForEveryIDShape(t *testing.T) {
	cases := []struct {
		label    string
		artifact scanner.Artifact
		wantKey  string
	}{
		{
			label:    "maven",
			artifact: scanner.Artifact{ID: "maven:org.slf4j:slf4j-api:2.0.13", Ecosystem: scanner.EcosystemMaven, Name: "org.slf4j:slf4j-api", Version: "2.0.13"},
			wantKey:  "cache/maven/org.slf4j/slf4j-api/2.0.13/sha",
		},
		{
			label:    "maven per-file",
			artifact: scanner.Artifact{ID: "maven:org.slf4j:slf4j-api:2.0.13:slf4j-api-2.0.13-sources.jar", Ecosystem: scanner.EcosystemMaven, Name: "org.slf4j:slf4j-api", Version: "2.0.13"},
			wantKey:  "cache/maven/org.slf4j/slf4j-api/2.0.13/slf4j-api-2.0.13-sources.jar/sha",
		},
		{
			label:    "maven namespaced index",
			artifact: scanner.Artifact{ID: "maven__private:com.mycompany:lib:1.0.0", Ecosystem: scanner.Ecosystem("maven__private"), Name: "com.mycompany:lib", Version: "1.0.0"},
			wantKey:  "cache/maven__private/com.mycompany/lib/1.0.0/sha",
		},
		{
			label:    "pypi three segments",
			artifact: scanner.Artifact{ID: "pypi:requests:2.31.0", Ecosystem: scanner.EcosystemPyPI, Name: "requests", Version: "2.31.0"},
			wantKey:  "cache/pypi/requests/2.31.0/sha",
		},
		{
			label:    "pypi four segments",
			artifact: scanner.Artifact{ID: "pypi:cffi:2.0.0:cffi-2.0.0-cp312-manylinux.whl", Ecosystem: scanner.EcosystemPyPI, Name: "cffi", Version: "2.0.0"},
			wantKey:  "cache/pypi/cffi/2.0.0/cffi-2.0.0-cp312-manylinux.whl/sha",
		},
		{
			label:    "npm scoped",
			artifact: scanner.Artifact{ID: "npm:babel_core:7.24.0", Ecosystem: scanner.EcosystemNPM, Name: "@babel/core", Version: "7.24.0"},
			wantKey:  "cache/npm/babel_core/7.24.0/sha",
		},
		{
			label:    "docker digest ref",
			artifact: scanner.Artifact{ID: "docker:docker_io_library_nginx:sha256:abc123", Ecosystem: scanner.EcosystemDocker, Name: "docker.io/library/nginx", Version: "sha256:abc123"},
			wantKey:  "cache/docker/docker_io_library_nginx/sha256/abc123/sha",
		},
	}
	store := &AzureBlobStore{prefix: "cache"}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			key, err := store.artifactObjectKey(tc.artifact, "sha")
			require.NoError(t, err)
			assert.Equal(t, tc.wantKey, key)

			getPrefix, err := store.objectKeyPrefixFromID(tc.artifact.ID)
			require.NoError(t, err)
			assert.True(t, cache.IsDirectChild(getPrefix, key), "Put key %q is not a direct child of Get prefix %q", key, getPrefix)
		})
	}
}

func TestArtifactObjectKey_InvalidID_ReturnsError(t *testing.T) {
	store := &AzureBlobStore{prefix: "cache"}
	_, err := store.artifactObjectKey(scanner.Artifact{ID: "maven", Name: "g:a", Version: "1"}, "sha")
	assert.Error(t, err)
}

// Two files of one Maven GAV get distinct keys, and neither is visible to Get
// or Delete of the legacy GAV ID (maven:g:a:v), whose prefix they extend
// (#411).
func TestArtifactObjectKey_MavenFilesOfOneGAV_DistinctAndNotUnderLegacyID(t *testing.T) {
	store := &AzureBlobStore{prefix: "cache"}
	jar := scanner.Artifact{ID: "maven:g:a:1.0:a-1.0.jar", Name: "g:a", Version: "1.0"}
	sources := scanner.Artifact{ID: "maven:g:a:1.0:a-1.0-sources.jar", Name: "g:a", Version: "1.0"}

	jarKey, err := store.artifactObjectKey(jar, "sha")
	require.NoError(t, err)
	sourcesKey, err := store.artifactObjectKey(sources, "sha")
	require.NoError(t, err)
	assert.NotEqual(t, jarKey, sourcesKey)

	jarPrefix, err := store.objectKeyPrefixFromID(jar.ID)
	require.NoError(t, err)
	assert.False(t, cache.IsDirectChild(jarPrefix, sourcesKey), "sources key must not be found for the jar ID")

	legacyPrefix, err := store.objectKeyPrefixFromID("maven:g:a:1.0")
	require.NoError(t, err)
	assert.False(t, cache.IsDirectChild(legacyPrefix, jarKey))
	assert.False(t, cache.IsDirectChild(legacyPrefix, sourcesKey))
}

func TestObjectKeyPrefixFromID_TraversalSegment_ReturnsError(t *testing.T) {
	store := &AzureBlobStore{prefix: "cache"}
	_, err := store.objectKeyPrefixFromID("maven:g:a:1.0:..")
	assert.Error(t, err)
}

// A Go module path keeps '/' inside one ID segment. Joining segments with '/'
// unescaped made go:a/b:v1, go:a:b/v1 and go:a:b:v1 share one object key, so
// Get of one ID returned another ID's object and Put of one deleted the
// other's (#423). Keys must be injective: distinct IDs never share a key and
// no ID's object is a direct child of another ID's prefix.
func TestArtifactObjectKey_SlashInSegment_KeysAreInjective(t *testing.T) {
	store := &AzureBlobStore{prefix: "cache"}
	ids := []string{
		"go:a/b:v1", "go:a:b/v1", "go:a:b:v1",
		"go:a/b/v1:x", "go:a:b/v1/x", "go:a%2fb:v1",
		"go:github.com/foo/bar/v2:v2.0.0", "go:github.com/foo/bar:v2/v2.0.0",
	}
	keys := map[string]string{}
	for _, id := range ids {
		key, err := store.artifactObjectKey(scanner.Artifact{ID: id}, "sha")
		require.NoError(t, err, id)
		if other, dup := keys[key]; dup {
			t.Fatalf("IDs %q and %q share object key %q", other, id, key)
		}
		keys[key] = id
	}
	for _, a := range ids {
		prefix, err := store.objectKeyPrefixFromID(a)
		require.NoError(t, err, a)
		for key, b := range keys {
			if b != a {
				assert.False(t, cache.IsDirectChild(prefix, key), "object of %q is visible to Get/Delete of %q", b, a)
			}
		}
	}
}

func TestArtifactObjectKey_GoModule_EscapesSlashInSegment(t *testing.T) {
	store := &AzureBlobStore{prefix: "cache"}
	key, err := store.artifactObjectKey(scanner.Artifact{ID: "go:github.com/google/uuid:v1.6.0"}, "sha")
	require.NoError(t, err)
	assert.Equal(t, "cache/go/github.com%2fgoogle%2fuuid/v1.6.0/sha", key)
}
