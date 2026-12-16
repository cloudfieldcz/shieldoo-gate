package model

import (
	"fmt"
	"strings"
)

// DockerInternalSafeNamePrefix starts the safe name of every internal (pushed)
// Docker repository. It differs from the legacy "_internal_" prefix and can
// never start an upstream safe name (registry hosts do not start with '_'),
// so the new names share no value with legacy or upstream names.
const DockerInternalSafeNamePrefix = "_push_"

// legacyDockerInternalSafeNamePrefix is the prefix of the pre-#414 scheme.
const legacyDockerInternalSafeNamePrefix = "_internal_"

// DockerInternalSafeName returns the artifact-id name segment of an internal
// (pushed) Docker repository. The mapping is injective, so two repositories
// never share an artifact id or an artifact_status row (#414): every
// character outside [a-z0-9.-] is escaped with '_' followed by a code
// ('_' -> "_u", '/' -> "_s", ':' -> "_c", '@' -> "_a", an uppercase letter
// -> "_x" + its lowercase form, anything else -> "_h" + 6 hex digits). The
// output matches ^[a-z0-9._-]+$ (cache key safe, no case-only differences on
// case-insensitive filesystems) and contains no ':' (artifact-id separator).
func DockerInternalSafeName(name string) string {
	var b strings.Builder
	b.WriteString(DockerInternalSafeNamePrefix)
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-':
			b.WriteRune(c)
		case c == '_':
			b.WriteString("_u")
		case c == '/':
			b.WriteString("_s")
		case c == ':':
			b.WriteString("_c")
		case c == '@':
			b.WriteString("_a")
		case c >= 'A' && c <= 'Z':
			b.WriteString("_x")
			b.WriteRune(c - 'A' + 'a')
		default:
			fmt.Fprintf(&b, "_h%06x", c)
		}
	}
	return b.String()
}

// LegacyDockerInternalSafeName returns the pre-#414 safe name of an internal
// Docker repository ("_internal_" + name with '/' replaced by '_'). It is not
// injective (team_a/app and team/a_app collide); only data migration 050 uses
// it, to find the rows to rewrite.
func LegacyDockerInternalSafeName(name string) string {
	return legacyDockerInternalSafeNamePrefix + strings.ReplaceAll(name, "/", "_")
}
