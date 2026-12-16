package cache

import (
	"fmt"
	"strings"
)

// ArtifactKeySegments splits an artifact ID into the storage key segments
// every cache backend uses. Each ':'-separated segment of the ID becomes one
// level of the key, so IDs of any length map to their own key:
//
//	pypi:requests:2.31.0                       -> pypi/requests/2.31.0
//	pypi:cffi:2.0.0:<wheel>                    -> pypi/cffi/2.0.0/<wheel>
//	maven:group:artifact:version:<file>        -> maven/group/artifact/version/<file>
//
// Put, Get, Delete and List all derive the key from the ID through this one
// function, never from the artifact's Name/Version, so a stored artifact is
// always found again (#402). An ID needs at least three segments
// (eco:name:version). Empty segments and "." / ".." path elements are
// rejected so a crafted ID cannot address another artifact's key.
func ArtifactKeySegments(artifactID string) ([]string, error) {
	segs := strings.Split(artifactID, ":")
	if len(segs) < 3 {
		return nil, fmt.Errorf("invalid artifact ID %q: expected eco:name:version[:...]", artifactID)
	}
	for _, seg := range segs {
		for _, el := range strings.Split(seg, "/") {
			if el == "" || el == "." || el == ".." {
				return nil, fmt.Errorf("invalid artifact ID %q: empty or relative path element", artifactID)
			}
		}
	}
	return segs, nil
}

// IsDirectChild reports whether key is an object stored directly under
// prefix (prefix + exactly one more path element). An artifact's object is
// <prefix>/<sha256>; a longer ID that extends this one (a per-file Maven or
// PyPI ID under a GAV / name:version ID) is nested deeper and must never be
// returned or deleted for the shorter ID.
func IsDirectChild(prefix, key string) bool {
	rest, ok := strings.CutPrefix(key, prefix)
	return ok && rest != "" && !strings.Contains(rest, "/")
}

// ArtifactIDFromKey recovers the artifact ID from a key relative to the
// backend prefix (<segments...>/<sha256>). It returns false for keys with
// fewer than three ID segments. IDs whose segments contain '/' (Go module
// paths) cannot be recovered exactly from an object-store key; List is a
// diagnostic helper only. The local backend escapes '/' inside a segment and
// decodes its directory names itself (internal/cache/local/encoding.go).
func ArtifactIDFromKey(rel string) (string, bool) {
	parts := strings.Split(rel, "/")
	if len(parts) < 4 {
		return "", false
	}
	return strings.Join(parts[:len(parts)-1], ":"), true
}
