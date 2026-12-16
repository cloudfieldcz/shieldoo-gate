package scanner

import (
	"fmt"
	"regexp"
	"strings"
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
// form and SQL LOWER fold case differently. Other ecosystems are not checked.
func ValidatePackageName(eco Ecosystem, name string) error {
	switch BaseEcosystem(eco) {
	case EcosystemNuGet, EcosystemPyPI:
		for i := 0; i < len(name); i++ {
			if name[i] >= 0x80 {
				return fmt.Errorf("%s package name %q must be ASCII", BaseEcosystem(eco), name)
			}
		}
	}
	return nil
}
