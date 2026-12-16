package azureblob

import (
	"strings"
	"testing"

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
			assert.True(t, strings.HasPrefix(key, getPrefix), "Put key %q is not under Get prefix %q", key, getPrefix)
		})
	}
}

func TestArtifactObjectKey_InvalidID_ReturnsError(t *testing.T) {
	store := &AzureBlobStore{prefix: "cache"}
	_, err := store.artifactObjectKey(scanner.Artifact{ID: "maven", Name: "g:a", Version: "1"}, "sha")
	assert.Error(t, err)
}
