package manifest

import (
	"net/url"
	"regexp"
	"strings"
)

// OSV.dev only matches OS (distribution) packages against release-qualified
// ecosystems: "Alpine:v3.20", "Debian:12", "Ubuntu:22.04:LTS", "AlmaLinux:9",
// "Rocky Linux:9" (https://ossf.github.io/osv-schema/#affectedpackage-field).
// A query against the bare "Alpine" / "Debian" ecosystem returns nothing, so
// the release has to be derived from the SBOM.

// osReleaseEcosystems are the OS ecosystems that OSV only answers with a
// release suffix. "RPM" stands for rpm distributions we cannot map to an OSV
// ecosystem (Red Hat needs a CPE, which an SBOM does not carry).
var osReleaseEcosystems = map[string]bool{
	"Alpine":      true,
	"Debian":      true,
	"Ubuntu":      true,
	"AlmaLinux":   true,
	"Rocky Linux": true,
	"RPM":         true,
}

// IsOSEcosystem reports whether eco is an OS ecosystem that needs a release
// to be queried on OSV.
func IsOSEcosystem(eco string) bool { return osReleaseEcosystems[eco] }

var (
	reMajorMinor = regexp.MustCompile(`^v?(\d+)\.(\d+)`)
	reMajor      = regexp.MustCompile(`^(\d+)(?:\.|$)`)
	reUbuntu     = regexp.MustCompile(`^(\d{2})\.(\d{2})`)
)

// OSVEcosystemFor returns the ecosystem string to send to OSV for a package of
// base ecosystem eco on distribution release (e.g. "3.20.3", "12", "22.04").
// Non-OS ecosystems are returned unchanged. It returns "" when eco is an OS
// ecosystem and release does not map to an OSV release: the package must then
// be skipped rather than queried against the bare ecosystem.
func OSVEcosystemFor(eco, release string) string {
	if !IsOSEcosystem(eco) {
		return eco
	}
	release = strings.TrimSpace(release)
	switch eco {
	case "Alpine":
		if m := reMajorMinor.FindStringSubmatch(release); m != nil {
			return "Alpine:v" + m[1] + "." + m[2]
		}
	case "Debian", "AlmaLinux", "Rocky Linux":
		if m := reMajor.FindStringSubmatch(release); m != nil {
			return eco + ":" + m[1]
		}
	case "Ubuntu":
		if m := reUbuntu.FindStringSubmatch(release); m != nil {
			v := "Ubuntu:" + m[1] + "." + m[2]
			// LTS releases are YY.04 with an even year; OSV requires the suffix.
			if m[2] == "04" && (m[1][1]-'0')%2 == 0 {
				v += ":LTS"
			}
			return v
		}
	}
	return ""
}

// purlParts is the subset of a Package URL the OSV mapping needs.
type purlParts struct {
	typ        string // lower-case purl type
	namespace  string // lower-case first namespace segment
	qualifiers url.Values
}

func parsePurl(purl string) (purlParts, bool) {
	if !strings.HasPrefix(purl, "pkg:") {
		return purlParts{}, false
	}
	rest := strings.TrimPrefix(purl, "pkg:")
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	var p purlParts
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		q, err := url.ParseQuery(rest[i+1:])
		if err == nil {
			p.qualifiers = q
		}
		rest = rest[:i]
	}
	segs := strings.Split(rest, "/")
	if len(segs) < 2 || segs[0] == "" {
		return purlParts{}, false
	}
	p.typ = strings.ToLower(segs[0])
	if len(segs) > 2 {
		p.namespace = strings.ToLower(segs[1])
	}
	return p, true
}

// distroRelease extracts the release from a purl distro qualifier. syft writes
// "<id>-<version>" ("alpine-3.20.3", "debian-12"), Trivy writes the version
// alone for Alpine ("3.20.3") and "<id>-<version>" for Debian/Ubuntu.
func distroRelease(distro string) string {
	distro = strings.TrimSpace(distro)
	if distro == "" {
		return ""
	}
	if i := strings.IndexByte(distro, '-'); i > 0 && (distro[0] < '0' || distro[0] > '9') {
		return distro[i+1:]
	}
	return distro
}

// osvNameFromPurl returns the package name OSV indexes an OS package under.
// Alpine, Debian and Ubuntu advisories are keyed by source package, which
// syft/Trivy record in the "upstream" qualifier ("openssl", "glibc@2.35").
func osvNameFromPurl(p purlParts, name string) string {
	if p.qualifiers == nil {
		return name
	}
	up := p.qualifiers.Get("upstream")
	if i := strings.IndexByte(up, '@'); i >= 0 {
		up = up[:i]
	}
	if up = strings.TrimSpace(up); up != "" {
		return up
	}
	return name
}
