package cache

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestArtifactKeySegments_IDShapes_SplitsEverySegment(t *testing.T) {
	cases := map[string][]string{
		"pypi:requests:2.31.0":                           {"pypi", "requests", "2.31.0"},
		"pypi:cffi:2.0.0:cffi-2.0.0-cp312-manylinux.whl": {"pypi", "cffi", "2.0.0", "cffi-2.0.0-cp312-manylinux.whl"},
		"maven:org.slf4j:slf4j-api:2.0.13:slf4j-api-2.0.13-sources.jar": {
			"maven", "org.slf4j", "slf4j-api", "2.0.13", "slf4j-api-2.0.13-sources.jar",
		},
		"docker:docker_io_library_nginx:sha256:abc": {"docker", "docker_io_library_nginx", "sha256", "abc"},
		"go:github.com/google/uuid:v1.6.0":          {"go", "github.com/google/uuid", "v1.6.0"},
	}
	for id, want := range cases {
		got, err := ArtifactKeySegments(id)
		require.NoError(t, err, id)
		assert.Equal(t, want, got, id)
	}
}

func TestArtifactKeySegments_InvalidID_ReturnsError(t *testing.T) {
	for _, id := range []string{
		"", "pypi", "pypi:requests",
		"pypi::1.0", "pypi:requests:",
		"pypi:..:1.0", "pypi:requests:..", "maven:g:a:1.0:..",
		"go:github.com/../x:v1", "go:github.com//x:v1", "go:./x:v1",
	} {
		_, err := ArtifactKeySegments(id)
		assert.Error(t, err, id)
	}
}

func TestIsDirectChild_NestedKeys_OnlyDirectObjectMatches(t *testing.T) {
	prefix := "cache/maven/g/a/1.0/"
	assert.True(t, IsDirectChild(prefix, "cache/maven/g/a/1.0/abc123"))
	assert.False(t, IsDirectChild(prefix, "cache/maven/g/a/1.0/a-1.0-sources.jar/abc123"))
	assert.False(t, IsDirectChild(prefix, "cache/maven/g/a/1.0/"))
	assert.False(t, IsDirectChild(prefix, "cache/maven/g/a/1.0.1/abc123"))
	assert.False(t, IsDirectChild(prefix, "other/abc123"))
}

func TestArtifactIDFromKey_RoundTripsKeySegments(t *testing.T) {
	id, ok := ArtifactIDFromKey("maven/org.slf4j/slf4j-api/2.0.13/slf4j-api-2.0.13.jar/abc")
	require.True(t, ok)
	assert.Equal(t, "maven:org.slf4j:slf4j-api:2.0.13:slf4j-api-2.0.13.jar", id)

	id, ok = ArtifactIDFromKey("pypi/requests/2.31.0/abc")
	require.True(t, ok)
	assert.Equal(t, "pypi:requests:2.31.0", id)

	_, ok = ArtifactIDFromKey("pypi/requests/abc")
	assert.False(t, ok)
}
