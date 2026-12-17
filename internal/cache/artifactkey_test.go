package cache

import (
	"strings"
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

func TestObjectKeySegments_SlashInSegment_EscapedAndInjective(t *testing.T) {
	got, err := ObjectKeySegments("go:github.com/google/uuid:v1.6.0")
	require.NoError(t, err)
	assert.Equal(t, []string{"go", "github.com%2fgoogle%2fuuid", "v1.6.0"}, got)

	got, err = ObjectKeySegments("pypi:cffi:2.0.0:cffi-2.0.0-cp312-manylinux.whl")
	require.NoError(t, err)
	assert.Equal(t, []string{"pypi", "cffi", "2.0.0", "cffi-2.0.0-cp312-manylinux.whl"}, got, "segments without / or % keep their key")

	seen := map[string]string{}
	for _, id := range []string{"go:a/b:v1", "go:a:b/v1", "go:a:b:v1", "go:a%2fb:v1", "go:a%252fb:v1"} {
		segs, err := ObjectKeySegments(id)
		require.NoError(t, err, id)
		key := strings.Join(segs, "/")
		if other, dup := seen[key]; dup {
			t.Fatalf("IDs %q and %q share key %q", other, id, key)
		}
		seen[key] = id
	}
}

func TestObjectKeySegments_InvalidID_ReturnsError(t *testing.T) {
	for _, id := range []string{"pypi:requests", "go:github.com/../x:v1", "go:github.com//x:v1"} {
		_, err := ObjectKeySegments(id)
		assert.Error(t, err, id)
	}
}

func TestEscapeObjectKeySegment_RoundTrip_Exact(t *testing.T) {
	for _, seg := range []string{"plain", "a/b", "a%b", "%2f", "a/%/b", "100%", "/"} {
		esc := EscapeObjectKeySegment(seg)
		assert.NotContains(t, esc, "/", seg)
		back, ok := UnescapeObjectKeySegment(esc)
		require.True(t, ok, seg)
		assert.Equal(t, seg, back)
	}
}

func TestUnescapeObjectKeySegment_NonCanonical_ReturnsFalse(t *testing.T) {
	for _, seg := range []string{"a%2Fb", "a%41", "a%", "a%2", "a/b"} {
		_, ok := UnescapeObjectKeySegment(seg)
		assert.False(t, ok, seg)
	}
}

func TestArtifactIDFromKey_EscapedGoKey_RecoversExactID(t *testing.T) {
	id, ok := ArtifactIDFromKey("go/github.com%2fgoogle%2fuuid/v1.6.0/abc")
	require.True(t, ok)
	assert.Equal(t, "go:github.com/google/uuid:v1.6.0", id)

	_, ok = ArtifactIDFromKey("go/github.com%2Fgoogle/v1.6.0/abc")
	assert.False(t, ok)
}
