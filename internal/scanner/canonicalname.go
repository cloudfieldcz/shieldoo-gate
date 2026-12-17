package scanner

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// pypiNameSeparatorRe matches runs of PEP 503 separators (`-`, `_`, `.`).
var pypiNameSeparatorRe = regexp.MustCompile(`[-_.]+`)

// CanonicalPackageName returns the canonical form of a package name for the
// given ecosystem. Used by adapters, policy matching, override insertion, and
// admin search to ensure all references key on a single, predictable name
// regardless of the source spelling.
//
// PyPI: lowercase ASCII with `[-_.]+` collapsed to `-` (PEP 503).
// NuGet: lowercase ASCII. NuGet package ids are officially case-insensitive and
// NuGet clients lowercase them in V3 registration / flat-container URLs, so the
// gate must match (and scope-glob) on the lowercased form — otherwise a private
// index scoped with `MyCompany.*` would never claim the `mycompany.*` requests
// the client actually sends, silently re-opening dependency-confusion (the very
// thing `packages` scoping exists to prevent). See issue #32 security review.
// Other ecosystems: returned unchanged.
//
// A namespaced ecosystem of an extra upstream index (`nuget__corp`,
// `pypi__corp`, see adapter.NamespacedEcosystem) follows the rules of its base
// ecosystem.
func CanonicalPackageName(eco Ecosystem, name string) string {
	switch BaseEcosystem(eco) {
	case EcosystemPyPI:
		return asciiLower(pypiNameSeparatorRe.ReplaceAllString(name, "-"))
	case EcosystemNuGet:
		return asciiLower(name)
	default:
		return name
	}
}

// CanonicalVersion returns the canonical form of a package version for the
// given ecosystem. NuGet versions (also `nuget__<index>`) are case-insensitive
// — `2.0.0-RC1` and `2.0.0-rc1` are the same package — and NuGet clients
// request the lowercase form from the flat container, so they are folded to
// lowercase ASCII (asciiLower, same reasoning as CanonicalPackageName). Every
// other ecosystem is returned unchanged.
func CanonicalVersion(eco Ecosystem, version string) string {
	if BaseEcosystem(eco) == EcosystemNuGet {
		return asciiLower(version)
	}
	return version
}

// CanonicalArtifactID builds the `<eco>:<name>:<version>` artifact ID from the
// canonical name and version. Adapters whose ecosystem folds case (NuGet) must
// key artifacts, artifact_status and the cache on this form so that two
// spellings of one package share one verdict and one quarantine.
func CanonicalArtifactID(eco Ecosystem, name, version string) string {
	return string(eco) + ":" + CanonicalPackageName(eco, name) + ":" + CanonicalVersion(eco, version)
}

// BaseEcosystem strips the `__<index>` suffix of a namespaced ecosystem
// (adapter.NamespacedEcosystem): `nuget__corp` → `nuget`. A bare ecosystem is
// returned unchanged. Index names never contain "__", so the first
// separator is the boundary.
func BaseEcosystem(eco Ecosystem) Ecosystem {
	if base, _, ok := strings.Cut(string(eco), "__"); ok {
		return Ecosystem(base)
	}
	return eco
}

// IsKnownEcosystem reports whether eco is a known base ecosystem, or a known
// base ecosystem namespaced with a valid index name (`npm__private`), in the
// exact lowercase form the adapters write. The scan engine refuses any other
// value rather than matching no scanner.
func IsKnownEcosystem(eco Ecosystem) bool {
	base, index, namespaced := strings.Cut(string(eco), "__")
	switch Ecosystem(base) {
	case EcosystemPyPI, EcosystemNPM, EcosystemDocker, EcosystemNuGet, EcosystemMaven, EcosystemRubyGems, EcosystemGo:
	default:
		return false
	}
	return !namespaced || indexNameRe.MatchString(index)
}

// asciiLower folds ASCII A-Z only. Unicode case mapping (strings.ToLower)
// would turn look-alikes such as the Kelvin sign U+212A into "k" and differs
// from SQL LOWER (ASCII-only in SQLite, locale-aware in PostgreSQL).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// ValidatePackageName rejects names that cannot be canonicalised safely:
// for NuGet and PyPI (also `__<index>` ecosystems) the name must be ASCII —
// both registries only allow ASCII ids, and outside ASCII the Go canonical
// form and SQL LOWER fold case differently. A Docker name must be a current
// safe name (model.ParseDockerSafeName). Other ecosystems are not checked.
func ValidatePackageName(eco Ecosystem, name string) error {
	switch BaseEcosystem(eco) {
	case EcosystemDocker:
		// Docker artifacts are named by their injective safe name (#414,
		// #415); a legacy or registry/path spelling matches no artifact, so
		// a DENY on it would be stored and never apply.
		if _, _, ok := model.ParseDockerSafeName(name); !ok {
			return fmt.Errorf("docker name %q is not a Docker artifact name: use the artifact's name, e.g. %q for docker.io/library/nginx or %q for a pushed myteam/app",
				name, model.DockerUpstreamSafeName("docker.io", "library/nginx"), model.DockerInternalSafeName("myteam/app"))
		}
	case EcosystemNuGet, EcosystemPyPI:
		for i := 0; i < len(name); i++ {
			if name[i] >= 0x80 {
				return fmt.Errorf("%s package name %q must be ASCII", BaseEcosystem(eco), name)
			}
		}
	}
	return nil
}

// indexNameRe mirrors the config rule for upstream index names (^[a-z0-9-]+$).
var indexNameRe = regexp.MustCompile(`^[a-z0-9-]+$`)

// CanonicalEcosystem validates an ecosystem typed by an admin and returns its
// canonical (lowercase ASCII) form: a known base ecosystem, optionally
// followed by `__<index>` (adapter.NamespacedEcosystem). Artifacts always
// carry the lowercase form, so an override stored as `PyPI` would never
// match anything.
func CanonicalEcosystem(raw string) (Ecosystem, error) {
	eco := asciiLower(strings.TrimSpace(raw))
	base, index, namespaced := strings.Cut(eco, "__")
	switch Ecosystem(base) {
	case EcosystemPyPI, EcosystemNPM, EcosystemDocker, EcosystemNuGet, EcosystemMaven, EcosystemRubyGems, EcosystemGo:
	default:
		return "", fmt.Errorf("unknown ecosystem %q: expected one of pypi, npm, docker, nuget, maven, rubygems, go (optionally <ecosystem>__<index>)", raw)
	}
	if namespaced && !indexNameRe.MatchString(index) {
		return "", fmt.Errorf("invalid ecosystem %q: the index name after __ must match ^[a-z0-9-]+$", raw)
	}
	return Ecosystem(eco), nil
}
