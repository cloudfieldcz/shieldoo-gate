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
// release suffix (true) and the generic package types of distributions with
// no OSV mapping at all (false): "RPM" (Red Hat, CentOS, Fedora, Amazon
// Linux, SUSE — Red Hat needs a CPE, which an SBOM does not carry), "APK"
// and "DEB" (derivatives such as postmarketos, kali, linuxmint).
var osReleaseEcosystems = map[string]bool{
	"Alpine":      true,
	"Debian":      true,
	"Ubuntu":      true,
	"AlmaLinux":   true,
	"Rocky Linux": true,
	"RPM":         false,
	"APK":         false,
	"DEB":         false,
}

// IsOSEcosystem reports whether eco is an OS ecosystem that needs a release
// to be queried on OSV, or an OS package type OSV cannot be queried for.
func IsOSEcosystem(eco string) bool {
	_, ok := osReleaseEcosystems[eco]
	return ok
}

// IsUnsupportedOSEcosystem reports whether eco is an OS package type with no
// OSV ecosystem at all, so no SBOM data can make it queryable.
func IsUnsupportedOSEcosystem(eco string) bool {
	supported, ok := osReleaseEcosystems[eco]
	return ok && !supported
}

// sourceKeyedEcosystems are the OS ecosystems whose OSV records are keyed by
// source package. AlmaLinux and Rocky Linux records are keyed by binary rpm
// name (openssl-libs), and syft's rpm "upstream" qualifier is a src.rpm file
// name, so rpm packages are always queried by their own name.
var sourceKeyedEcosystems = map[string]bool{"Alpine": true, "Debian": true, "Ubuntu": true}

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

// Trivy CycloneDX properties carrying the source package of an OS package.
const (
	trivySrcName    = "aquasecurity:trivy:SrcName"
	trivySrcVersion = "aquasecurity:trivy:SrcVersion"
	trivySrcRelease = "aquasecurity:trivy:SrcRelease"
	trivySrcEpoch   = "aquasecurity:trivy:SrcEpoch"
)

// osvQueryNameVersion returns the name and version to query OSV with for an
// OS package of base ecosystem eco.
//
// Alpine, Debian and Ubuntu advisories are keyed by source package, so the
// source name and version are used when the SBOM records them: syft writes
// the purl qualifier "upstream=<src>" or "upstream=<src>@<srcversion>" (the
// version only when it differs from the binary's, e.g. binNMU "+b1"), Trivy
// writes the aquasecurity:trivy:SrcName / SrcVersion / SrcRelease / SrcEpoch
// properties. Without source data the binary name and version are used.
//
// rpm ecosystems use the binary name. OSV compares rpm versions with the
// epoch, so a purl "epoch" qualifier is folded into a version that lacks one
// (without it, already fixed advisories match).
func osvQueryNameVersion(eco string, p purlParts, c cdxComponent) (string, string) {
	name, version := c.Name, c.Version
	if !sourceKeyedEcosystems[eco] {
		if epoch := p.qualifiers.Get("epoch"); epoch != "" && epoch != "0" && !strings.Contains(version, ":") {
			version = epoch + ":" + version
		}
		return name, version
	}
	if up := strings.TrimSpace(p.qualifiers.Get("upstream")); up != "" {
		srcName, srcVersion, _ := strings.Cut(up, "@")
		if srcName = strings.TrimSpace(srcName); srcName != "" {
			name = srcName
			if srcVersion = strings.TrimSpace(srcVersion); srcVersion != "" {
				version = srcVersion
			}
			return name, version
		}
	}
	if src := c.property(trivySrcName); src != "" {
		name = src
		if v := c.property(trivySrcVersion); v != "" {
			if r := c.property(trivySrcRelease); r != "" {
				v += "-" + r
			}
			if e := c.property(trivySrcEpoch); e != "" && e != "0" {
				v = e + ":" + v
			}
			version = v
		}
	}
	return name, version
}
