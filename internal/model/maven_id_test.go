package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMavenArtifactID_FilesOfOneGAV_Distinct(t *testing.T) {
	jar := MavenArtifactID("maven", "org.slf4j", "slf4j-api", "2.0.13", "slf4j-api-2.0.13.jar")
	sources := MavenArtifactID("maven", "org.slf4j", "slf4j-api", "2.0.13", "slf4j-api-2.0.13-sources.jar")
	assert.Equal(t, "maven:org.slf4j:slf4j-api:2.0.13:slf4j-api-2.0.13.jar", jar)
	assert.Equal(t, "maven:org.slf4j:slf4j-api:2.0.13:slf4j-api-2.0.13-sources.jar", sources)
	assert.NotEqual(t, jar, sources)
}

func TestParseMavenArtifactID_PerFileID_RoundTrips(t *testing.T) {
	id := MavenArtifactID("maven__private", "com.mycompany", "lib", "1.0.0", "lib-1.0.0-linux-x86_64.jar")
	got, ok := ParseMavenArtifactID(id)
	require.True(t, ok)
	assert.Equal(t, MavenID{
		Ecosystem: "maven__private", GroupID: "com.mycompany", ArtifactID: "lib",
		Version: "1.0.0", Filename: "lib-1.0.0-linux-x86_64.jar",
	}, got)
	assert.Equal(t, "com.mycompany:lib", got.Name())
	assert.Equal(t, "-linux-x86_64.jar", got.FileKind())
}

func TestParseMavenArtifactID_NotPerFileMaven_ReturnsFalse(t *testing.T) {
	for _, id := range []string{
		"maven:g:a:1.0",         // legacy GAV ID
		"maven:g:a:*",           // typosquat placeholder
		"pypi:cffi:2.0.0:x.whl", // other ecosystem
		"mavenx:g:a:1.0:a-1.0.jar",
		"maven:g:a:1.0:a-1.0.jar:extra",
		"maven:g::1.0:a-1.0.jar",
	} {
		_, ok := ParseMavenArtifactID(id)
		assert.False(t, ok, id)
	}
}

func TestMavenID_FileKind_ClassifierAndExtension(t *testing.T) {
	cases := map[string]string{
		"a-1.0.jar":                 ".jar",
		"a-1.0-sources.jar":         "-sources.jar",
		"a-1.0.war":                 ".war",
		"a-1.0-20240101.1200-1.jar": "-20240101.1200-1.jar",
		"other-name.jar":            "other-name.jar",
	}
	for filename, want := range cases {
		m := MavenID{Ecosystem: "maven", GroupID: "g", ArtifactID: "a", Version: "1.0", Filename: filename}
		assert.Equal(t, want, m.FileKind(), filename)
	}
}

func TestIsMavenEcosystem_DefaultAndNamespaced(t *testing.T) {
	assert.True(t, IsMavenEcosystem("maven"))
	assert.True(t, IsMavenEcosystem("maven__private"))
	assert.False(t, IsMavenEcosystem("mavenx"))
	assert.False(t, IsMavenEcosystem("npm"))
}

func TestMavenID_GAVID_DropsFilename(t *testing.T) {
	m, ok := ParseMavenArtifactID("maven__corp:com.x:lib:1.0:lib-1.0-sources.jar")
	require.True(t, ok)
	assert.Equal(t, "maven__corp:com.x:lib:1.0", m.GAVID())
}
