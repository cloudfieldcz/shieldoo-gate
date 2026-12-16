package local

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// maxEncodedSegmentLen caps an encoded directory name well below the common
// 255-byte file-name limit. Every escaped byte costs three bytes, so a long
// Go module path with uppercase letters would otherwise fail with
// ENAMETOOLONG and never cache. Longer encodings are replaced by
// "~" + hex(sha256(raw segment)); '~' is always escaped in the regular form,
// so the two forms cannot collide.
const maxEncodedSegmentLen = 200

// hashedSegmentPrefix marks a hashed (non-reversible) directory name.
const hashedSegmentPrefix = "~"

// The local backend stores every artifact ID segment (cache.ArtifactKeySegments)
// as exactly one directory name. Segments may legitimately contain characters
// that are unsafe or ambiguous in a file name: '/' in Go module paths and
// Docker/npm names, '+' in Go "+incompatible" and PyPI "+local" versions,
// uppercase letters (which collide on case-insensitive filesystems).
//
// encodeSegment maps a segment to a directory name with this scheme:
//
//   - bytes in [a-z0-9._-] are kept as is;
//   - every other byte (including '%', '/', '+', and A-Z) becomes "%xx",
//     two lowercase hex digits.
//
// Properties the cache relies on:
//
//   - Injective: '%' is always escaped, so every '%' in the output starts a
//     three-byte escape and decoding is unambiguous. Two distinct segments
//     never share a name.
//   - Case-insensitive-safe: the output contains no uppercase letters, so
//     case folding cannot merge two names either.
//   - Traversal-proof: the output never contains a path separator, and the
//     segments "." / ".." (and empty) are rejected, so a name is always a
//     single path element under the cache root.
//   - Bounded: an encoding longer than maxEncodedSegmentLen becomes
//     "~" + 64 hex digits of sha256(segment). Such names are not decodable,
//     so List skips them (List has no production caller).
//   - Backward compatible for lowercase IDs: segments made only of
//     [a-z0-9._-] (the only ones the old layout accepted, minus uppercase)
//     keep their old directory name.

// encodeSegment returns the directory name for one ID segment.
func encodeSegment(s string) (string, error) {
	if s == "" || s == "." || s == ".." {
		return "", fmt.Errorf("local cache: invalid name component %q: empty or relative path element", s)
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c < 0x20 || c == 0x7f:
			return "", fmt.Errorf("local cache: invalid name component %q: contains control character", s)
		case c == '\\':
			// No ecosystem uses a backslash in an ID; it is a path separator
			// on Windows. Reject rather than encode.
			return "", fmt.Errorf("local cache: invalid name component %q: contains backslash", s)
		case isSafeByte(c):
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02x", c)
		}
	}
	if b.Len() > maxEncodedSegmentLen {
		sum := sha256.Sum256([]byte(s))
		return hashedSegmentPrefix + hex.EncodeToString(sum[:]), nil
	}
	return b.String(), nil
}

// decodeSegment reverses encodeSegment. It accepts only canonical encodings
// (lowercase hex, no escaped safe byte, no uppercase), so names that
// encodeSegment could not have produced, such as directories of the old
// layout with uppercase letters, are reported as not decodable.
func decodeSegment(name string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if isSafeByte(c) {
			b.WriteByte(c)
			continue
		}
		if c != '%' || i+2 >= len(name) {
			return "", false
		}
		hi, ok1 := lowerHexVal(name[i+1])
		lo, ok2 := lowerHexVal(name[i+2])
		if !ok1 || !ok2 {
			return "", false
		}
		v := hi<<4 | lo
		if isSafeByte(v) {
			return "", false
		}
		b.WriteByte(v)
		i += 2
	}
	out := b.String()
	if enc, err := encodeSegment(out); err != nil || enc != name {
		return "", false
	}
	return out, true
}

func isSafeByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
}

func lowerHexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	}
	return 0, false
}
