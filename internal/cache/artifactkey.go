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

// ObjectKeySegments returns the key segments the object-store backends (S3,
// Azure Blob, GCS) join with '/' to build an artifact's key: the segments of
// ArtifactKeySegments with every '/' and '%' inside a segment escaped
// (EscapeObjectKeySegment). Without the escape a Go module path such as
// "a/b" spread over several key levels, so go:a/b:v1, go:a:b/v1 and go:a:b:v1
// shared one key and Get/Put/Delete of one ID touched another ID's object
// (#423). With it the key is injective: every '/' in the key separates two ID
// segments.
func ObjectKeySegments(artifactID string) ([]string, error) {
	segs, err := ArtifactKeySegments(artifactID)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(segs))
	for i, seg := range segs {
		out[i] = EscapeObjectKeySegment(seg)
	}
	return out, nil
}

// EscapeObjectKeySegment escapes '%' as "%25" and '/' as "%2f" (lowercase hex,
// the same "%xx" form the local backend uses). '%' is always escaped, so the
// mapping is injective and UnescapeObjectKeySegment reverses it exactly.
// Segments without '/' and '%' (every ecosystem except Go module paths) keep
// their pre-#423 key.
func EscapeObjectKeySegment(seg string) string {
	if !strings.ContainsAny(seg, "%/") {
		return seg
	}
	var b strings.Builder
	for i := 0; i < len(seg); i++ {
		switch c := seg[i]; c {
		case '%':
			b.WriteString("%25")
		case '/':
			b.WriteString("%2f")
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// UnescapeObjectKeySegment reverses EscapeObjectKeySegment. It accepts only
// canonical escapes ("%25", "%2f") and no raw '/', so a key level that
// EscapeObjectKeySegment could not have produced is reported as not decodable.
func UnescapeObjectKeySegment(seg string) (string, bool) {
	if strings.Contains(seg, "/") {
		return "", false
	}
	if !strings.Contains(seg, "%") {
		return seg, true
	}
	var b strings.Builder
	for i := 0; i < len(seg); i++ {
		if seg[i] != '%' {
			b.WriteByte(seg[i])
			continue
		}
		switch {
		case strings.HasPrefix(seg[i:], "%25"):
			b.WriteByte('%')
		case strings.HasPrefix(seg[i:], "%2f"):
			b.WriteByte('/')
		default:
			return "", false
		}
		i += 2
	}
	return b.String(), true
}

// ArtifactIDFromKey recovers the artifact ID from an object-store key
// relative to the backend prefix (<escaped segments...>/<sha256>, see
// ObjectKeySegments). It returns false for keys with fewer than three ID
// segments and for key levels that are not canonical escapes. A Go key of the
// pre-#423 layout spreads the module path over several levels and decodes to
// a wrong ID; List is a diagnostic helper only. The local backend decodes its
// own directory names (internal/cache/local/encoding.go).
func ArtifactIDFromKey(rel string) (string, bool) {
	parts := strings.Split(rel, "/")
	if len(parts) < 4 {
		return "", false
	}
	segs := make([]string, len(parts)-1)
	for i, p := range parts[:len(parts)-1] {
		seg, ok := UnescapeObjectKeySegment(p)
		if !ok {
			return "", false
		}
		segs[i] = seg
	}
	return strings.Join(segs, ":"), true
}
