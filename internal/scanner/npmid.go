package scanner

import (
	"fmt"
	"strconv"
	"strings"
)

// npm artifact ID name encoding (issue #412).
//
// An artifact ID is `<eco>:<name>:<version>` and the name segment doubles as a
// cache path component, so it may contain neither ':' nor '/' and must match
// the cache backends' `[a-zA-Z0-9._-]` charset. The legacy encoding dropped
// '@' and mapped '/' to '_', which made the scoped `@foo/bar` and the unscoped
// `foo_bar` share one ID (verdict, overrides, quarantine and cache entry).
//
// The encoding is:
//
//	unscoped  name          -> name                      (unchanged)
//	scoped    @scope/name   -> _<len(scope)>_<scope>_<name>
//
// e.g. `@foo/bar` -> `_3_foo_bar`. npm forbids package names starting with
// '_' (and '.'), and the adapter rejects such unscoped names, so the leading
// '_' marks the scoped namespace and cannot be produced by an unscoped name.
// The decimal length prefix makes the scope boundary unambiguous even when the
// scope or name itself contains '_' (`@a_b/c` vs `@a/b_c`). Leading zeros in
// the length are rejected so every package has exactly one encoding.

// EncodeNPMArtifactName returns the artifact-ID name segment for an npm
// package name. It rejects names that are empty, contain ':' or an
// unexpected '/', are malformed scoped names, or are unscoped names starting
// with '_' or '.' (reserved: the encoded scoped namespace / hidden paths).
func EncodeNPMArtifactName(pkg string) (string, error) {
	if pkg == "" {
		return "", fmt.Errorf("npm artifact name: empty package name")
	}
	if strings.Contains(pkg, ":") {
		return "", fmt.Errorf("npm artifact name: %q contains ':'", pkg)
	}
	if !strings.HasPrefix(pkg, "@") {
		if strings.Contains(pkg, "/") {
			return "", fmt.Errorf("npm artifact name: unscoped name %q contains '/'", pkg)
		}
		if pkg[0] == '_' || pkg[0] == '.' {
			return "", fmt.Errorf("npm artifact name: unscoped name %q must not start with '_' or '.'", pkg)
		}
		return pkg, nil
	}
	scope, name, ok := strings.Cut(pkg[1:], "/")
	if !ok || scope == "" || name == "" || strings.Contains(name, "/") {
		return "", fmt.Errorf("npm artifact name: malformed scoped name %q", pkg)
	}
	return "_" + strconv.Itoa(len(scope)) + "_" + scope + "_" + name, nil
}

// DecodeNPMArtifactName reverses EncodeNPMArtifactName. Legacy (pre-#412)
// segments of scoped packages decode as unscoped names; they no longer exist
// after data migration 048 except as kept quarantine stubs.
func DecodeNPMArtifactName(seg string) (string, error) {
	if seg == "" {
		return "", fmt.Errorf("npm artifact name: empty segment")
	}
	if seg[0] == '.' {
		return "", fmt.Errorf("npm artifact name: segment %q starts with '.'", seg)
	}
	if seg[0] != '_' {
		return seg, nil
	}
	rest := seg[1:]
	digits, tail, ok := strings.Cut(rest, "_")
	if !ok || digits == "" || (len(digits) > 1 && digits[0] == '0') {
		return "", fmt.Errorf("npm artifact name: malformed scoped segment %q", seg)
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n <= 0 || len(tail) < n+2 || tail[n] != '_' {
		return "", fmt.Errorf("npm artifact name: malformed scoped segment %q", seg)
	}
	scope, name := tail[:n], tail[n+1:]
	if strings.ContainsAny(scope+name, "/:") {
		return "", fmt.Errorf("npm artifact name: malformed scoped segment %q", seg)
	}
	return "@" + scope + "/" + name, nil
}

// ArtifactIDNameSegment returns the artifact-ID name segment for a package
// name in eco. npm names (including extra-index `npm__<index>` ecosystems) are
// encoded with EncodeNPMArtifactName; other ecosystems, and npm names that
// cannot be encoded, are returned unchanged. Use it where an ID is only a
// label (audit rows); the serve path must use EncodeNPMArtifactName and refuse
// on error.
func ArtifactIDNameSegment(eco Ecosystem, name string) string {
	if BaseEcosystem(eco) != EcosystemNPM {
		return name
	}
	enc, err := EncodeNPMArtifactName(name)
	if err != nil {
		return name
	}
	return enc
}

// ArtifactIDPackageName returns the package name carried in an artifact-ID
// name segment: npm segments are decoded, everything else (and undecodable
// npm segments) is returned unchanged.
func ArtifactIDPackageName(eco Ecosystem, seg string) string {
	if BaseEcosystem(eco) != EcosystemNPM {
		return seg
	}
	name, err := DecodeNPMArtifactName(seg)
	if err != nil {
		return seg
	}
	return name
}
