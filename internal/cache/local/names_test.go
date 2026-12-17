package local

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFinalName_Extensions_KeptOrDropped(t *testing.T) {
	cases := map[string]string{
		"/tmp/shieldoo-gate-docker-manifest-1.json": "artifact.json",
		"/tmp/shieldoo-gate-pypi-1.tmp":             "artifact.tmp",
		"/tmp/noext":                                "artifact",
		"/tmp/x.JSON":                               "artifact",
		"/tmp/x.":                                   "artifact",
		"/tmp/x.abcdefghijklmnopq":                  "artifact",
		"/tmp/x.a%b":                                "artifact",
	}
	for in, want := range cases {
		assert.Equal(t, want, finalName(in), in)
	}
}

func TestIsFinalName_Variants(t *testing.T) {
	assert.True(t, isFinalName("artifact"))
	assert.True(t, isFinalName("artifact.tmp"))
	assert.False(t, isFinalName("artifacts"))
	assert.False(t, isFinalName("shieldoo-gate-pypi-1.tmp"))
	assert.False(t, isFinalName(".tmp-1"))
}
