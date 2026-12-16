package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsHardQuarantine_KnownPrefixes_ReturnsTrue(t *testing.T) {
	for _, r := range []string{
		"INTEGRITY VIOLATION: cached file SHA256 mismatch",
		"tag mutability detected: upstream digest changed",
		"sandbox behavioral analysis: wrote to ~/.ssh",
		"manual quarantine via API",
		"",
		"   ",
	} {
		assert.True(t, IsHardQuarantine(r), r)
	}
}

func TestIsHardQuarantine_PolicyVerdict_ReturnsFalse(t *testing.T) {
	for _, r := range []string{
		"verdict MALICIOUS meets block threshold",
		"strict mode: verdict SUSPICIOUS (effective severity HIGH)",
		"required scanner unavailable",
		"license: GPL-3.0 is blocked",
	} {
		assert.False(t, IsHardQuarantine(r), r)
	}
}
