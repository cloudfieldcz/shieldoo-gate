package local

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEncodeSegment_SafeLowercase_Unchanged(t *testing.T) {
	for _, s := range []string{"pypi", "requests", "2.31.0", "go__corp", "my-pkg_1.0"} {
		got, err := encodeSegment(s)
		require.NoError(t, err)
		assert.Equal(t, s, got)
	}
}

func TestEncodeSegment_SlashPlusUppercase_Escaped(t *testing.T) {
	cases := map[string]string{
		"github.com/stretchr/testify": "github.com%2fstretchr%2ftestify",
		"v2.0.0+incompatible":         "v2.0.0%2bincompatible",
		"1.0+local.1":                 "1.0%2blocal.1",
		"github.com/Azure/sdk":        "github.com%2f%41zure%2fsdk",
		"%2f":                         "%252f",
		"@scope":                      "%40scope",
	}
	for in, want := range cases {
		got, err := encodeSegment(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
}

func TestEncodeSegment_TraversalAndControl_Rejected(t *testing.T) {
	for _, s := range []string{"", ".", "..", "a\\b", "evil\x00", "a\nb", "a\x7fb"} {
		_, err := encodeSegment(s)
		assert.Error(t, err, "%q", s)
	}
}

func TestEncodeSegment_OutputNeverContainsSeparatorOrUppercase(t *testing.T) {
	for _, s := range []string{"a/b/../c", "/etc/passwd", "ABC", "x+y/z", "ü"} {
		got, err := encodeSegment(s)
		require.NoError(t, err)
		assert.NotContains(t, got, "/")
		assert.NotContains(t, got, "\\")
		assert.Regexp(t, `^[a-z0-9._%-]+$`, got)
		assert.NotEqual(t, "..", got)
	}
}

// Distinct inputs that differ only by case, by a literal escape sequence or by
// '+' vs its encoded form must never map to the same (case-folded) name.
func TestEncodeSegment_DistinctInputs_DistinctOutputs(t *testing.T) {
	inputs := []string{
		"foo", "Foo", "FOO",
		"v1+incompatible", "v1%2bincompatible", "v1%2Bincompatible",
		"a/b", "a%2fb", "a%2Fb", "a_b", "a-b", "a.b",
		"github.com/Azure/x", "github.com/azure/x", "github.com%2fazure%2fx",
	}
	seen := map[string]string{}
	for _, in := range inputs {
		got, err := encodeSegment(in)
		require.NoError(t, err)
		if prev, ok := seen[got]; ok {
			t.Fatalf("collision: %q and %q both encode to %q", prev, in, got)
		}
		seen[got] = in
	}
}

func TestDecodeSegment_RoundTrip_ReturnsOriginal(t *testing.T) {
	for _, s := range []string{"requests", "github.com/Azure/sdk", "v2.0.0+incompatible", "%2f", "ü@x"} {
		enc, err := encodeSegment(s)
		require.NoError(t, err)
		dec, ok := decodeSegment(enc)
		require.True(t, ok, s)
		assert.Equal(t, s, dec)
	}
}

func TestDecodeSegment_NonCanonical_Rejected(t *testing.T) {
	// Uppercase (legacy layout), uppercase hex, escaped safe byte, bad escape.
	for _, s := range []string{"Foo", "a%2Fb", "%61", "a%2", "a%zz", "a+b"} {
		_, ok := decodeSegment(s)
		assert.False(t, ok, s)
	}
}

// A long segment (every '/' or uppercase letter costs 3 bytes) is stored
// under a fixed-length hashed name instead of failing with ENAMETOOLONG.
func TestEncodeSegment_LongSegment_HashedName(t *testing.T) {
	long := "github.com/" + strings.Repeat("A", 120)
	got, err := encodeSegment(long)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(got, "~"), got)
	assert.Len(t, got, 1+64)
	again, _ := encodeSegment(long)
	assert.Equal(t, got, again)
	other, _ := encodeSegment(long + "B")
	assert.NotEqual(t, got, other)
	// '~' is escaped in normal output, so a short segment cannot produce it.
	short, _ := encodeSegment("~" + got[1:5])
	assert.False(t, strings.HasPrefix(short, "~"))
	_, ok := decodeSegment(got)
	assert.False(t, ok, "hashed names are not decodable; List skips them")
}

func TestEncodeSegment_AtLimit_NotHashed(t *testing.T) {
	s := strings.Repeat("a", maxEncodedSegmentLen)
	got, err := encodeSegment(s)
	require.NoError(t, err)
	assert.Equal(t, s, got)
}
