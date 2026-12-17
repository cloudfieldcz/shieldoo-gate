package model

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// DockerInternalSafeNamePrefix starts the safe name of every internal (pushed)
// Docker repository. It differs from the legacy "_internal_" prefix and can
// never start an upstream safe name (registry hosts do not start with '_'),
// so the new names share no value with legacy or upstream names.
const DockerInternalSafeNamePrefix = "_push_"

// DockerUpstreamSafeNamePrefix starts the safe name of every pull-through
// (upstream) Docker repository (#415). Legacy upstream names start with a
// registry host character, never with '_', and the prefix differs from
// DockerInternalSafeNamePrefix, so new upstream names share no value with
// legacy names or internal names.
const DockerUpstreamSafeNamePrefix = "_pull_"

// legacyDockerInternalSafeNamePrefix is the prefix of the pre-#414 scheme.
const legacyDockerInternalSafeNamePrefix = "_internal_"

// dockerEscape writes the injective escaping of s: every character outside
// [a-z0-9.-] is escaped with '_' followed by a code ('_' -> "_u", '/' -> "_s",
// ':' -> "_c", '@' -> "_a", an uppercase letter -> "_x" + its lowercase form,
// anything else -> "_h" + 6 hex digits).
func dockerEscape(b *strings.Builder, s string) {
	for _, c := range s {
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
			fmt.Fprintf(b, "_h%06x", c)
		}
	}
}

// dockerUnescape reverses dockerEscape. ok is false for a string that
// dockerEscape cannot produce.
func dockerUnescape(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '_' {
			b.WriteByte(c)
			continue
		}
		if i+1 >= len(s) {
			return "", false
		}
		i++
		switch s[i] {
		case 'u':
			b.WriteByte('_')
		case 's':
			b.WriteByte('/')
		case 'c':
			b.WriteByte(':')
		case 'a':
			b.WriteByte('@')
		case 'x':
			if i+1 >= len(s) || s[i+1] < 'a' || s[i+1] > 'z' {
				return "", false
			}
			i++
			b.WriteByte(s[i] - 'a' + 'A')
		case 'h':
			if i+6 >= len(s) {
				return "", false
			}
			// 6 hex digits reach 0xffffff, past utf8.MaxRune: parse into
			// 24 bits (fits int32) and reject anything that is not a
			// valid rune (above U+10FFFF or a surrogate) instead of
			// letting WriteRune turn it into U+FFFD.
			r, err := strconv.ParseUint(s[i+1:i+7], 16, 24)
			if err != nil || !utf8.ValidRune(rune(r)) {
				return "", false
			}
			b.WriteRune(rune(r))
			i += 6
		default:
			return "", false
		}
	}
	return b.String(), true
}

// DockerInternalSafeName returns the artifact-id name segment of an internal
// (pushed) Docker repository. The mapping is injective, so two repositories
// never share an artifact id or an artifact_status row (#414): the name is
// escaped with dockerEscape. The output matches ^[a-z0-9._-]+$ (cache key
// safe, no case-only differences on case-insensitive filesystems) and
// contains no ':' (artifact-id separator).
func DockerInternalSafeName(name string) string {
	var b strings.Builder
	b.WriteString(DockerInternalSafeNamePrefix)
	dockerEscape(&b, name)
	return b.String()
}

// DockerUpstreamSafeName returns the artifact-id name segment of a
// pull-through Docker repository: DockerUpstreamSafeNamePrefix followed by
// the escaped "registry/path". A registry host contains no '/', so the first
// escaped '/' separates the two and the mapping is injective (#415):
// docker.io/team_a/app and docker.io/team/a_app get distinct artifact ids,
// statuses, overrides and cache keys. Same output alphabet as
// DockerInternalSafeName.
func DockerUpstreamSafeName(registry, path string) string {
	var b strings.Builder
	b.WriteString(DockerUpstreamSafeNamePrefix)
	dockerEscape(&b, registry+"/"+path)
	return b.String()
}

// ParseDockerSafeName returns the repository a safe name stands for:
// (registry, path) for an upstream name, ("", name) for an internal one.
// ok is false for any other string, including legacy safe names, which are
// not reversible, and non-canonical spellings (e.g. "_h000061" for 'a'): the
// result re-encodes to exactly safe, so one repository has one valid name.
func ParseDockerSafeName(safe string) (registry, path string, ok bool) {
	registry, path, ok = parseDockerSafeName(safe)
	if !ok {
		return "", "", false
	}
	if registry == "" {
		ok = DockerInternalSafeName(path) == safe
	} else {
		ok = DockerUpstreamSafeName(registry, path) == safe
	}
	if !ok {
		return "", "", false
	}
	return registry, path, true
}

func parseDockerSafeName(safe string) (registry, path string, ok bool) {
	switch {
	case strings.HasPrefix(safe, DockerUpstreamSafeNamePrefix):
		ref, ok := dockerUnescape(strings.TrimPrefix(safe, DockerUpstreamSafeNamePrefix))
		if !ok {
			return "", "", false
		}
		registry, path, found := strings.Cut(ref, "/")
		if !found || registry == "" || path == "" {
			return "", "", false
		}
		return registry, path, true
	case strings.HasPrefix(safe, DockerInternalSafeNamePrefix):
		name, ok := dockerUnescape(strings.TrimPrefix(safe, DockerInternalSafeNamePrefix))
		if !ok || name == "" {
			return "", "", false
		}
		return "", name, true
	}
	return "", "", false
}

// LegacyDockerInternalSafeName returns the pre-#414 safe name of an internal
// Docker repository ("_internal_" + name with '/' replaced by '_'). It is not
// injective (team_a/app and team/a_app collide); only data migration 050 uses
// it, to find the rows to rewrite.
func LegacyDockerInternalSafeName(name string) string {
	return legacyDockerInternalSafeNamePrefix + strings.ReplaceAll(name, "/", "_")
}

// LegacyDockerUpstreamSafeName returns the pre-#415 safe name of a
// pull-through Docker repository (registry with '.' and ':' replaced by '_',
// '_', path with '/' replaced by '_'). It is not injective (team_a/app and
// team/a_app collide); only data migration 051 uses it, to find the rows to
// rewrite.
func LegacyDockerUpstreamSafeName(registry, path string) string {
	return strings.NewReplacer(".", "_", ":", "_").Replace(registry) + "_" + strings.ReplaceAll(path, "/", "_")
}
