package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsHardQuarantine_UnmarkedReasons_ReturnsTrue(t *testing.T) {
	for _, r := range []string{
		"INTEGRITY VIOLATION: cached file SHA256 mismatch",
		"tag mutability detected: upstream digest changed",
		"sandbox behavioral analysis: wrote to ~/.ssh",
		"manual quarantine via API",
		"threat feed: verdict MALICIOUS meets block threshold",
		"verdict MALICIOUS meets block threshold",
		"license policy: GPL-3.0 is blocked",
		"",
		"   ",
	} {
		assert.True(t, IsHardQuarantine(r), r)
	}
}

func TestIsHardQuarantine_SoftMarker_ReturnsFalse(t *testing.T) {
	for _, r := range []string{
		SoftReason("verdict MALICIOUS meets block threshold"),
		SoftReason("typosquat: similar to requests"),
		SoftLicenseReason("GPL-3.0 is blocked"),
	} {
		assert.False(t, IsHardQuarantine(r), r)
	}
}

func TestIsLicenseQuarantine_OnlyLicenseMarker_ReturnsTrue(t *testing.T) {
	assert.True(t, IsLicenseQuarantine(SoftLicenseReason("GPL-3.0 is blocked")))
	assert.False(t, IsLicenseQuarantine(SoftReason("verdict MALICIOUS")))
	assert.False(t, IsLicenseQuarantine("license policy: GPL"))
}

func TestSoftReason_AlreadyMarked_IsIdempotent(t *testing.T) {
	r := SoftReason("x")
	assert.Equal(t, r, SoftReason(r))
	l := SoftLicenseReason("y")
	assert.Equal(t, l, SoftLicenseReason(l))
}

func TestSQLIsSoftQuarantine_Column_ComparesExactPrefix(t *testing.T) {
	assert.Equal(t, "SUBSTR(s.quarantine_reason, 1, 17) = 'soft quarantine: '", SQLIsSoftQuarantine("s.quarantine_reason"))
}
