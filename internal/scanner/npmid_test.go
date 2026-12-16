package scanner

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncodeNPMArtifactName_ScopedAndUnscopedTwin_Distinct(t *testing.T) {
	scoped, err := EncodeNPMArtifactName("@foo/bar")
	require.NoError(t, err)
	unscoped, err := EncodeNPMArtifactName("foo_bar")
	require.NoError(t, err)
	assert.Equal(t, "_3_foo_bar", scoped)
	assert.Equal(t, "foo_bar", unscoped)
	assert.NotEqual(t, scoped, unscoped)
}

func TestEncodeNPMArtifactName_ScopeWithSeparators_Injective(t *testing.T) {
	// Without the length prefix "@a_b/c" and "@a/b_c" would both encode to
	// something like "_a_b_c".
	a, err := EncodeNPMArtifactName("@a_b/c")
	require.NoError(t, err)
	b, err := EncodeNPMArtifactName("@a/b_c")
	require.NoError(t, err)
	assert.NotEqual(t, a, b)
}

func TestEncodeNPMArtifactName_InvalidNames_ReturnError(t *testing.T) {
	for _, name := range []string{
		"", "_private", ".hidden", "@foo", "@/bar", "@foo/", "@foo/bar/baz",
		"a:b", "@a:b/c", "@a/b:c", "foo/bar",
	} {
		_, err := EncodeNPMArtifactName(name)
		assert.Error(t, err, "name %q", name)
	}
}

func TestDecodeNPMArtifactName_RoundTrip_ReturnsOriginal(t *testing.T) {
	for _, name := range []string{
		"lodash", "foo_bar", "foo.bar", "foo-bar", "@foo/bar", "@a_b/c", "@a/b_c",
		"@angular/core", "@types/node", "@my.org/pkg.name", "@x1234567890/y",
	} {
		enc, err := EncodeNPMArtifactName(name)
		require.NoError(t, err, name)
		dec, err := DecodeNPMArtifactName(enc)
		require.NoError(t, err, name)
		assert.Equal(t, name, dec)
	}
}

func TestDecodeNPMArtifactName_Malformed_ReturnsError(t *testing.T) {
	for _, enc := range []string{
		"", "_", "_x_foo_bar", "_3foo_bar", "_9_foo_bar", "_3_foo-bar", "_3_foo_", "_0__bar", ".x", "_03_foo_bar",
	} {
		_, err := DecodeNPMArtifactName(enc)
		assert.Error(t, err, "enc %q", enc)
	}
}

func TestArtifactIDPackageName_NPMScoped_Decodes(t *testing.T) {
	assert.Equal(t, "@foo/bar", ArtifactIDPackageName(EcosystemNPM, "_3_foo_bar"))
	assert.Equal(t, "@foo/bar", ArtifactIDPackageName("npm__corp", "_3_foo_bar"))
	assert.Equal(t, "foo_bar", ArtifactIDPackageName(EcosystemNPM, "foo_bar"))
	assert.Equal(t, "_3_foo_bar", ArtifactIDPackageName(EcosystemPyPI, "_3_foo_bar"))
}

func TestArtifactIDNameSegment_NPMScoped_Encodes(t *testing.T) {
	assert.Equal(t, "_3_foo_bar", ArtifactIDNameSegment(EcosystemNPM, "@foo/bar"))
	assert.Equal(t, "_3_foo_bar", ArtifactIDNameSegment("npm__corp", "@foo/bar"))
	assert.Equal(t, "requests", ArtifactIDNameSegment(EcosystemPyPI, "requests"))
	// Unencodable npm names pass through so callers that only label (audit
	// rows) still get something readable.
	assert.Equal(t, "@broken", ArtifactIDNameSegment(EcosystemNPM, "@broken"))
}
