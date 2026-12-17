package manifest

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseCycloneDXComponents_OSPackagesWithDistroQualifier_ReleaseQualifiedEcosystem(t *testing.T) {
	body := []byte(`{"bomFormat":"CycloneDX","components":[
	  {"type":"library","name":"musl","version":"1.2.5-r0","purl":"pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64&distro=alpine-3.20.3"},
	  {"type":"library","name":"libcrypto3","version":"3.3.2-r0","purl":"pkg:apk/alpine/libcrypto3@3.3.2-r0?arch=x86_64&upstream=openssl&distro=alpine-3.20.3"},
	  {"type":"library","name":"libssl3","version":"3.0.11-1~deb12u2","purl":"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&upstream=openssl&distro=debian-12.5"},
	  {"type":"library","name":"libc6","version":"2.35-0ubuntu3.8","purl":"pkg:deb/ubuntu/libc6@2.35-0ubuntu3.8?arch=amd64&upstream=glibc%402.35&distro=ubuntu-22.04"},
	  {"type":"library","name":"bash","version":"5.2.15","purl":"pkg:deb/ubuntu/bash@5.2.15?distro=ubuntu-23.10"},
	  {"type":"library","name":"curl","version":"8.0","purl":"pkg:apk/alpine/curl@8.0?distro=3.19.1"},
	  {"type":"library","name":"openssl","version":"3.0.7","purl":"pkg:rpm/rocky/openssl@3.0.7?distro=rocky-9.3"},
	  {"type":"library","name":"openssl","version":"3.0.7","purl":"pkg:rpm/almalinux/openssl@3.0.7?distro=almalinux-9.4"},
	  {"type":"library","name":"glibc","version":"2.40-r1","purl":"pkg:apk/wolfi/glibc@2.40-r1"},
	  {"type":"library","name":"requests","version":"2.31.0","purl":"pkg:pypi/requests@2.31.0"}
	]}`)
	got, err := ParseCycloneDXComponents(body)
	require.NoError(t, err)
	require.Len(t, got, 10)

	want := []struct{ eco, osvEco, osvName string }{
		{"Alpine", "Alpine:v3.20", "musl"},
		{"Alpine", "Alpine:v3.20", "openssl"},
		{"Debian", "Debian:12", "openssl"},
		{"Ubuntu", "Ubuntu:22.04:LTS", "glibc"},
		{"Ubuntu", "Ubuntu:23.10", "bash"},
		{"Alpine", "Alpine:v3.19", "curl"}, // Trivy style: distro=<version> only
		{"Rocky Linux", "Rocky Linux:9", "openssl"},
		{"AlmaLinux", "AlmaLinux:9", "openssl"},
		{"Wolfi", "Wolfi", "glibc"},
		{"PyPI", "PyPI", "requests"},
	}
	for i, w := range want {
		assert.Equal(t, w.eco, got[i].Ecosystem, "component %d ecosystem", i)
		assert.Equal(t, w.osvEco, got[i].OSVEcosystem, "component %d osv ecosystem", i)
		assert.Equal(t, w.osvName, got[i].OSVName, "component %d osv name", i)
	}
}

// Without a distro qualifier the release comes from the SBOM's
// operating-system component (Trivy / syft both emit one).
func TestParseCycloneDXComponents_OSComponentFallback_ReleaseFromSBOM(t *testing.T) {
	body := []byte(`{"bomFormat":"CycloneDX",
	  "metadata":{"component":{"type":"container","name":"debian:12"}},
	  "components":[
	  {"type":"operating-system","name":"debian","version":"12.7"},
	  {"type":"library","name":"zlib1g","version":"1:1.2.13","purl":"pkg:deb/debian/zlib1g@1:1.2.13?upstream=zlib"}
	]}`)
	got, err := ParseCycloneDXComponents(body)
	require.NoError(t, err)
	var zlib *CycloneDXComponent
	for i := range got {
		if got[i].Name == "zlib1g" {
			zlib = &got[i]
		}
	}
	require.NotNil(t, zlib)
	assert.Equal(t, "Debian", zlib.Ecosystem)
	assert.Equal(t, "Debian:12", zlib.OSVEcosystem)
	assert.Equal(t, "zlib", zlib.OSVName)
}

// No release anywhere: the OS package must not be queried against a bare
// ecosystem; OSVEcosystem stays empty and IsOSEcosystem flags it for counting.
func TestParseCycloneDXComponents_OSPackageWithoutRelease_NotQueryable(t *testing.T) {
	body := []byte(`{"bomFormat":"CycloneDX","components":[
	  {"type":"library","name":"musl","version":"1.2.5-r0","purl":"pkg:apk/alpine/musl@1.2.5-r0"},
	  {"type":"library","name":"bash","version":"5.2","purl":"pkg:deb/debian/bash@5.2?distro=debian-sid"},
	  {"type":"library","name":"openssl","version":"3.0.7","purl":"pkg:rpm/redhat/openssl@3.0.7?distro=redhat-9.3"}
	]}`)
	got, err := ParseCycloneDXComponents(body)
	require.NoError(t, err)
	require.Len(t, got, 3)
	for _, c := range got {
		assert.Empty(t, c.OSVEcosystem, c.Purl)
		assert.True(t, IsOSEcosystem(c.Ecosystem), c.Ecosystem)
	}
}

// The OS component of another distro must not lend its release to a package.
func TestParseCycloneDXComponents_OSComponentOtherDistro_NotUsed(t *testing.T) {
	body := []byte(`{"bomFormat":"CycloneDX","components":[
	  {"type":"operating-system","name":"alpine","version":"3.20.3"},
	  {"type":"library","name":"bash","version":"5.2","purl":"pkg:deb/debian/bash@5.2"}
	]}`)
	got, err := ParseCycloneDXComponents(body)
	require.NoError(t, err)
	for _, c := range got {
		if c.Name == "bash" {
			assert.Empty(t, c.OSVEcosystem)
		}
	}
}

func TestOSVEcosystemFor_Releases_Formats(t *testing.T) {
	cases := []struct{ eco, release, want string }{
		{"Alpine", "3.20.3", "Alpine:v3.20"},
		{"Alpine", "v3.18", "Alpine:v3.18"},
		{"Alpine", "edge", ""},
		{"Debian", "12", "Debian:12"},
		{"Debian", "11.9", "Debian:11"},
		{"Debian", "sid", ""},
		{"Ubuntu", "22.04", "Ubuntu:22.04:LTS"},
		{"Ubuntu", "24.04", "Ubuntu:24.04:LTS"},
		{"Ubuntu", "23.04", "Ubuntu:23.04"},
		{"Ubuntu", "24.10", "Ubuntu:24.10"},
		{"Ubuntu", "jammy", ""},
		{"AlmaLinux", "8.10", "AlmaLinux:8"},
		{"Rocky Linux", "9", "Rocky Linux:9"},
		{"RPM", "9.3", ""},
		{"Alpine", "", ""},
		{"Wolfi", "", "Wolfi"},
		{"Chainguard", "", "Chainguard"},
		{"PyPI", "", "PyPI"},
		{"", "", ""},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, OSVEcosystemFor(c.eco, c.release), "%s/%s", c.eco, c.release)
	}
}

// The E2E docker fixture must produce a release-qualified Alpine query, or
// the E2E stack (which forwards to real OSV) can never see an OS finding.
func TestParseCycloneDXComponents_E2EDockerFixture_AlpineV310(t *testing.T) {
	body, err := os.ReadFile("../../../tests/e2e-shell/fixtures/vuln-scan/sbom-docker-vulnerable.json")
	require.NoError(t, err)
	got, err := ParseCycloneDXComponents(body)
	require.NoError(t, err)
	var found bool
	for _, c := range got {
		if c.Name == "openssl" {
			found = true
			assert.Equal(t, "Alpine:v3.10", c.OSVEcosystem)
			assert.Equal(t, "openssl", c.OSVName)
		}
	}
	assert.True(t, found)
}

// Query name/version per generator shape: syft upstream with and without a
// source version, Trivy Src* properties, rpm keyed by binary name.
func TestParseCycloneDXComponents_OSQueryNameVersion_PerGeneratorShape(t *testing.T) {
	body := []byte(`{"bomFormat":"CycloneDX","components":[
	  {"type":"library","name":"libc-bin","version":"2.36-9+deb12u4+b1","purl":"pkg:deb/debian/libc-bin@2.36-9+deb12u4+b1?upstream=glibc%402.36-9%2Bdeb12u4&distro=debian-12"},
	  {"type":"library","name":"libssl3","version":"3.0.11-1~deb12u2","purl":"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?upstream=openssl&distro=debian-12"},
	  {"type":"library","name":"zlib1g","version":"1:1.2.13.dfsg-1","purl":"pkg:deb/debian/zlib1g@1:1.2.13.dfsg-1?distro=debian-12.5",
	   "properties":[{"name":"aquasecurity:trivy:SrcName","value":"zlib"},{"name":"aquasecurity:trivy:SrcVersion","value":"1.2.13.dfsg"},
	                 {"name":"aquasecurity:trivy:SrcRelease","value":"1"},{"name":"aquasecurity:trivy:SrcEpoch","value":"1"}]},
	  {"type":"library","name":"libcrypto3","version":"3.3.1-r0","purl":"pkg:apk/alpine/libcrypto3@3.3.1-r0?distro=3.20.3",
	   "properties":[{"name":"aquasecurity:trivy:SrcName","value":"openssl"},{"name":"aquasecurity:trivy:SrcVersion","value":"3.3.1-r0"}]},
	  {"type":"library","name":"openssl-libs","version":"1:3.0.7-24.el9","purl":"pkg:rpm/almalinux/openssl-libs@1:3.0.7-24.el9?upstream=openssl-3.0.7-24.el9.src.rpm&distro=almalinux-9.4"},
	  {"type":"library","name":"openssl-libs","version":"3.0.7-24.el9","purl":"pkg:rpm/rocky/openssl-libs@3.0.7-24.el9?epoch=1&distro=rocky-9.3"}
	]}`)
	got, err := ParseCycloneDXComponents(body)
	require.NoError(t, err)
	require.Len(t, got, 6)
	want := []struct{ eco, name, version string }{
		{"Debian:12", "glibc", "2.36-9+deb12u4"},
		{"Debian:12", "openssl", "3.0.11-1~deb12u2"},
		{"Debian:12", "zlib", "1:1.2.13.dfsg-1"},
		{"Alpine:v3.20", "openssl", "3.3.1-r0"},
		{"AlmaLinux:9", "openssl-libs", "1:3.0.7-24.el9"},
		{"Rocky Linux:9", "openssl-libs", "1:3.0.7-24.el9"}, // epoch from the purl qualifier
	}
	for i, w := range want {
		assert.Equal(t, w.eco, got[i].OSVEcosystem, "component %d", i)
		assert.Equal(t, w.name, got[i].OSVName, "component %d", i)
		assert.Equal(t, w.version, got[i].OSVVersion, "component %d", i)
	}
	assert.Equal(t, "libc-bin", got[0].Name)
	assert.Equal(t, "2.36-9+deb12u4+b1", got[0].Version)
}

// Derivatives are not queried against their parent distro's releases.
func TestParseCycloneDXComponents_DistroDerivatives_UnsupportedNotQueried(t *testing.T) {
	body := []byte(`{"bomFormat":"CycloneDX","components":[
	  {"type":"library","name":"bash","version":"5.2","purl":"pkg:deb/kali/bash@5.2?distro=kali-2024.1"},
	  {"type":"library","name":"bash","version":"5.2","purl":"pkg:deb/linuxmint/bash@5.2?distro=linuxmint-21"},
	  {"type":"library","name":"musl","version":"1.2","purl":"pkg:apk/postmarketos/musl@1.2?distro=postmarketos-24.06"}
	]}`)
	got, err := ParseCycloneDXComponents(body)
	require.NoError(t, err)
	require.Len(t, got, 3)
	for _, c := range got {
		assert.Empty(t, c.OSVEcosystem, c.Purl)
		assert.True(t, IsUnsupportedOSEcosystem(c.Ecosystem), c.Ecosystem)
	}
	assert.Equal(t, "DEB", got[0].Ecosystem)
	assert.Equal(t, "APK", got[2].Ecosystem)
	assert.False(t, IsUnsupportedOSEcosystem("Alpine"))
	assert.False(t, IsUnsupportedOSEcosystem("PyPI"))
}

// Trivy writes the OS family as the rpm purl namespace: "alma" (not
// "almalinux") and "rocky", with distro=<family>-<version> and an
// operating-system component named after the family.
func TestParseCycloneDXComponents_TrivyAlmaNamespace_AlmaLinux(t *testing.T) {
	body := []byte(`{"bomFormat":"CycloneDX","components":[
	  {"type":"operating-system","name":"alma","version":"9.4"},
	  {"type":"library","name":"openssl-libs","version":"1:3.0.7-24.el9","purl":"pkg:rpm/alma/openssl-libs@3.0.7-24.el9?arch=x86_64&epoch=1&distro=alma-9.4"},
	  {"type":"library","name":"bash","version":"5.1.8-9.el9","purl":"pkg:rpm/alma/bash@5.1.8-9.el9?arch=x86_64"}
	]}`)
	got, err := ParseCycloneDXComponents(body)
	require.NoError(t, err)
	var n int
	for _, c := range got {
		if c.Purl == "" {
			continue
		}
		n++
		assert.Equal(t, "AlmaLinux", c.Ecosystem, c.Purl)
		assert.Equal(t, "AlmaLinux:9", c.OSVEcosystem, c.Purl)
	}
	assert.Equal(t, 2, n)
	assert.Equal(t, "AlmaLinux", EcosystemFromPurl("pkg:rpm/alma/x@1"))
}
