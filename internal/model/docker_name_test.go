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

func TestDockerUpstreamSafeName_CollidingLegacyNames_AreDistinct(t *testing.T) {
	pairs := [][4]string{
		{"docker.io", "team_a/app", "docker.io", "team/a_app"},
		{"docker.io", "library/a/b", "docker.io", "library/a_b"},
		{"ghcr.io", "Org/app", "ghcr.io", "org/app"},
		{"my.reg:5000", "a/b", "my.reg_5000", "a/b"},
	}
	for _, p := range pairs {
		assert.NotEqual(t, DockerUpstreamSafeName(p[0], p[1]), DockerUpstreamSafeName(p[2], p[3]), "%v", p)
	}
	assert.Equal(t, LegacyDockerUpstreamSafeName("docker.io", "team_a/app"), LegacyDockerUpstreamSafeName("docker.io", "team/a_app"), "the legacy scheme collides")
}

func TestDockerUpstreamSafeName_Output_IsCacheKeySafeAndDisjoint(t *testing.T) {
	safe := regexp.MustCompile(`^[a-z0-9._\-]+$`)
	for _, ref := range [][2]string{{"docker.io", "library/nginx"}, {"ghcr.io", "Org/App_v2"}, {"localhost:5000", "x/y"}} {
		got := DockerUpstreamSafeName(ref[0], ref[1])
		assert.Regexp(t, safe, got, ref)
		assert.Regexp(t, `^_pull_`, got, ref)
		assert.NotEqual(t, LegacyDockerUpstreamSafeName(ref[0], ref[1]), got)
	}
	assert.Equal(t, "_pull_docker.io_slibrary_snginx", DockerUpstreamSafeName("docker.io", "library/nginx"))
	assert.Equal(t, "docker_io_library_nginx", LegacyDockerUpstreamSafeName("docker.io", "library/nginx"))
	assert.Equal(t, "localhost_5000_x_y", LegacyDockerUpstreamSafeName("localhost:5000", "x/y"))
}

func TestParseDockerSafeName_RoundTrip_ReturnsRepository(t *testing.T) {
	for _, ref := range [][2]string{{"docker.io", "library/nginx"}, {"ghcr.io", "Org/App_v2"}, {"localhost:5000", "a/b@c"}, {"x.io", "é/z"}} {
		reg, path, ok := ParseDockerSafeName(DockerUpstreamSafeName(ref[0], ref[1]))
		assert.True(t, ok, ref)
		assert.Equal(t, ref[0], reg)
		assert.Equal(t, ref[1], path)
	}
	reg, path, ok := ParseDockerSafeName(DockerInternalSafeName("Team_a/app"))
	assert.True(t, ok)
	assert.Equal(t, "", reg)
	assert.Equal(t, "Team_a/app", path)
}

func TestParseDockerSafeName_LegacyOrMalformed_NotOK(t *testing.T) {
	for _, s := range []string{"docker_io_library_nginx", "_internal_a_b", "_pull_", "_pull_docker.io", "_pull_a_q", "_pull_a_sb_", "_pull_a_sb_xA", "_pull_a_sb_h00zz00", "_pull_a_sb_h000061", "_pull_a_sb_h0000E9", "_pull_a_sb_h00002f", ""} {
		_, _, ok := ParseDockerSafeName(s)
		assert.False(t, ok, s)
	}
}

func TestDockerUnescape_HexOutsideUnicode_NotOK(t *testing.T) {
	// "_h" + 6 hex digits can spell up to 0xffffff, past utf8.MaxRune; such
	// values and surrogates are not runes and must be rejected outright, not
	// decoded to U+FFFD.
	for _, s := range []string{"_h110000", "_hffffff", "_h00d800", "_h00dfff", "_h+00041"} {
		_, ok := dockerUnescape(s)
		assert.False(t, ok, s)
	}
	got, ok := dockerUnescape("_h10ffff")
	assert.True(t, ok)
	assert.Equal(t, "\U0010ffff", got)
}

func TestParseDockerSafeName_HexAboveMaxRune_NotOK(t *testing.T) {
	_, _, ok := ParseDockerSafeName("_push_a_hffffff")
	assert.False(t, ok)
}
