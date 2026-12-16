package model

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDockerInternalSafeName_CollidingLegacyNames_AreDistinct(t *testing.T) {
	pairs := [][2]string{
		{"team_a/app", "team/a_app"},
		{"team/a/b", "team/a_b"},
		{"Team/app", "team/app"},
		{"team/a:b", "team/a_b"},
		{"team/a@b", "team/a_b"},
		{"team/_sapp", "team//app"},
	}
	for _, p := range pairs {
		assert.NotEqual(t, DockerInternalSafeName(p[0]), DockerInternalSafeName(p[1]), "%q vs %q", p[0], p[1])
	}
	assert.Equal(t, LegacyDockerInternalSafeName("team_a/app"), LegacyDockerInternalSafeName("team/a_app"), "the legacy scheme collides")
}

func TestDockerInternalSafeName_Output_IsCacheKeySafe(t *testing.T) {
	safe := regexp.MustCompile(`^[a-zA-Z0-9._\-]+$`)
	for _, n := range []string{"myteam/myapp", "Team_A/App.v2", "a/b:c@d", "x/y-z/w"} {
		got := DockerInternalSafeName(n)
		assert.Regexp(t, safe, got, n)
		assert.Regexp(t, `^_push_`, got, n)
		assert.Regexp(t, `^[^A-Z]*$`, got, "no uppercase: case-insensitive filesystems must not merge names (%s)", n)
	}
	assert.Equal(t, "_push_myteam_smyapp", DockerInternalSafeName("myteam/myapp"))
	assert.Equal(t, "_internal_myteam_myapp", LegacyDockerInternalSafeName("myteam/myapp"))
}
