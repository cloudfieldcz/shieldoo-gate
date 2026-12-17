package manifest

import (
	"encoding/json"
	"fmt"
	"strings"
)

// cycloneDXDoc is the minimal subset of CycloneDX 1.4/1.5 we need to enumerate
// (purl, name, version, ecosystem) tuples for OSV batch queries.
type cycloneDXDoc struct {
	BomFormat  string         `json:"bomFormat"`
	Components []cdxComponent `json:"components"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	Name       string        `json:"name"`
	Group      string        `json:"group"`
	Version    string        `json:"version"`
	Purl       string        `json:"purl"`
	Properties []cdxProperty `json:"properties"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// property returns the value of the first property called name, or "".
func (c cdxComponent) property(name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return strings.TrimSpace(p.Value)
		}
	}
	return ""
}

// CycloneDXComponent is a normalized component view for OSV/Trivy lookups.
type CycloneDXComponent struct {
	Name      string
	Version   string
	Ecosystem string // base ecosystem ("PyPI", "Alpine", "Debian", ...)
	Purl      string
	// OSVEcosystem is the ecosystem to query OSV with: Ecosystem itself for
	// language packages, the release-qualified form ("Alpine:v3.20",
	// "Debian:12", "Ubuntu:22.04:LTS") for OS packages. Empty when the
	// package cannot be queried — for OS packages that means no release could
	// be derived from the purl distro qualifier or the SBOM's
	// operating-system component.
	OSVEcosystem string
	// OSVName / OSVVersion are the package name and version to query OSV
	// with. For Alpine, Debian and Ubuntu, whose OSV records are keyed by
	// source package, they are the source package (syft's purl "upstream"
	// qualifier or Trivy's aquasecurity:trivy:SrcName / SrcVersion
	// properties) when the SBOM carries one. Otherwise Name / Version.
	OSVName    string
	OSVVersion string
}

// ParseCycloneDXComponents returns a list of normalized components from an in-memory SBOM.
// Components without a name or version are dropped; operating-system components are
// returned like any other (their purl, if any, decides the ecosystem).
func ParseCycloneDXComponents(body []byte) ([]CycloneDXComponent, error) {
	var doc cycloneDXDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("manifest: unmarshal cyclonedx: %w", err)
	}
	if !strings.EqualFold(doc.BomFormat, "CycloneDX") {
		return nil, fmt.Errorf("manifest: bomFormat %q is not CycloneDX", doc.BomFormat)
	}
	// Operating-system components ({"type":"operating-system","name":"alpine",
	// "version":"3.20.3"}) give the release for OS packages whose purl lacks a
	// distro qualifier. Keyed by lower-case OS id, matched against the purl
	// namespace so one distro never lends its release to another.
	osReleases := map[string]string{}
	for _, c := range doc.Components {
		if strings.EqualFold(c.Type, "operating-system") && c.Name != "" && c.Version != "" {
			id := strings.ToLower(c.Name)
			if _, dup := osReleases[id]; !dup {
				osReleases[id] = c.Version
			}
		}
	}
	out := make([]CycloneDXComponent, 0, len(doc.Components))
	for _, c := range doc.Components {
		if c.Name == "" || c.Version == "" {
			continue
		}
		eco := EcosystemFromPurl(c.Purl)
		comp := CycloneDXComponent{
			Name:         c.Name,
			Version:      c.Version,
			Ecosystem:    eco,
			Purl:         c.Purl,
			OSVEcosystem: eco,
			OSVName:      c.Name,
			OSVVersion:   c.Version,
		}
		if IsOSEcosystem(eco) {
			p, _ := parsePurl(c.Purl)
			release := distroRelease(p.qualifiers.Get("distro"))
			if release == "" {
				release = osReleases[p.namespace]
			}
			comp.OSVEcosystem = OSVEcosystemFor(eco, release)
			comp.OSVName, comp.OSVVersion = osvQueryNameVersion(eco, p, c)
		}
		out = append(out, comp)
	}
	return out, nil
}

// EcosystemFromPurl extracts the OSV-canonical ecosystem name from a Package URL.
// Returns "" when the purl is empty or unrecognized.
func EcosystemFromPurl(purl string) string {
	if purl == "" {
		return ""
	}
	// pkg:<type>/<namespace>/<name>@<version> — we want <type>.
	if !strings.HasPrefix(purl, "pkg:") {
		return ""
	}
	rest := strings.TrimPrefix(purl, "pkg:")
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return ""
	}
	t := rest[:slash]
	ns := strings.ToLower(rest[slash+1:])
	if i := strings.IndexAny(ns, "/@?#"); i >= 0 {
		ns = ns[:i]
	}
	switch strings.ToLower(t) {
	case "pypi":
		return "PyPI"
	case "npm":
		return "npm"
	case "maven":
		return "Maven"
	case "gem":
		return "RubyGems"
	case "golang":
		return "Go"
	case "nuget":
		return "NuGet"
	// OS packages: only distributions OSV indexes under their own ecosystem
	// are mapped. Derivatives (kali, linuxmint, raspbian, postmarketos, …)
	// would be queried against their parent's releases with the derivative's
	// version numbers, so they get the generic APK / DEB type and are skipped.
	case "apk":
		switch ns {
		case "alpine":
			return "Alpine"
		case "wolfi":
			return "Wolfi"
		case "chainguard":
			return "Chainguard"
		}
		return "APK"
	case "deb":
		switch ns {
		case "debian":
			return "Debian"
		case "ubuntu":
			return "Ubuntu"
		}
		return "DEB"
	case "rpm":
		switch ns {
		case "almalinux", "alma": // syft writes almalinux, Trivy its OS family "alma"
			return "AlmaLinux"
		case "rocky":
			return "Rocky Linux"
		}
		return "RPM"
	}
	return ""
}
