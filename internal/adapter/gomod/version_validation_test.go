package gomod

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// .mod and .zip carry a canonical module version; the go command never asks
// for anything else there. A version with '/' or ':' used to flow into the
// artifact ID (go:a:b/v1, go:a:b:v1) and alias another module's cache key
// (#423).
func TestParseGoModRequest_InvalidDownloadVersion_ReturnsErrInvalidVersion(t *testing.T) {
	for _, p := range []string{
		"github.com/user/repo/@v/b/v1.zip",                   // '/' in version
		"github.com/user/repo/@v/b:v1.zip",                   // ':' in version
		"github.com/user/repo/@v/v1.2.3:x.mod",               // ':' in version
		"github.com/user/repo/@v/latest.zip",                 // not semver
		"github.com/user/repo/@v/master.mod",                 // a query, not a version
		"github.com/user/repo/@v/v1.2.zip",                   // valid semver, not canonical
		"github.com/user/repo/@v/1.2.3.zip",                  // missing v
		"github.com/user/repo/@v/v1.2.3+meta.zip",            // build metadata other than +incompatible
		"github.com/user/repo/@v/v2.0.0.zip",                 // v2 needs a /v2 path
		"github.com/user/repo/v2/@v/v1.0.0.zip",              // /v2 path needs v2.x
		"github.com/user/repo/v2/@v/v2.0.0+incompatible.zip", // +incompatible only without /vN
		"github.com/user/repo/@v/v1.6.0+incompatible.zip",    // +incompatible needs major >= 2
		"github.com/user/repo/@v/v1.0.0-RC1.zip",             // uppercase must be !-escaped
		"github.com/user/repo/@v/v1.0.0-!!x.zip",             // invalid escape
		"github.com/user/repo/@v/.zip",                       // empty
	} {
		_, err := parseGoModRequest(p)
		require.Error(t, err, p)
		assert.True(t, errors.Is(err, errInvalidVersion), "%s: %v", p, err)
	}
}

func TestParseGoModRequest_ValidDownloadVersions_Accepted(t *testing.T) {
	cases := map[string][2]string{
		"github.com/user/repo/@v/v1.2.3.zip":                               {"github.com/user/repo", "v1.2.3"},
		"github.com/user/repo/@v/v0.0.0-20240123185404-0f11ee6f2e0f.zip":   {"github.com/user/repo", "v0.0.0-20240123185404-0f11ee6f2e0f"},
		"github.com/user/repo/@v/v1.2.4-0.20240123185404-0f11ee6f2e0f.mod": {"github.com/user/repo", "v1.2.4-0.20240123185404-0f11ee6f2e0f"},
		"github.com/user/repo/@v/v2.3.0+incompatible.zip":                  {"github.com/user/repo", "v2.3.0+incompatible"},
		"github.com/user/repo/v2/@v/v2.1.0.zip":                            {"github.com/user/repo/v2", "v2.1.0"},
		"github.com/!azure/azure-sdk-for-go/@v/v68.0.0+incompatible.zip":   {"github.com/Azure/azure-sdk-for-go", "v68.0.0+incompatible"},
		"github.com/!burnt!sushi/toml/@v/v1.3.2.mod":                       {"github.com/BurntSushi/toml", "v1.3.2"},
		"github.com/user/repo/@v/v1.0.0-!r!c1.zip":                         {"github.com/user/repo", "v1.0.0-!r!c1"},
		"gopkg.in/yaml.v3/@v/v3.0.1.zip":                                   {"gopkg.in/yaml.v3", "v3.0.1"},
		"gopkg.in/check.v1/@v/v0.0.0-20161208181325-20d25e280405.mod":      {"gopkg.in/check.v1", "v0.0.0-20161208181325-20d25e280405"},
	}
	for p, want := range cases {
		parsed, err := parseGoModRequest(p)
		require.NoError(t, err, p)
		assert.Equal(t, want[0], parsed.modulePath, p)
		assert.Equal(t, want[1], parsed.version, p, "the version stays in its escaped wire form (artifact IDs unchanged)")
	}
}

// .info also answers version queries (`go get mod@master` asks for
// master.info), so only a malformed escaped version is rejected there.
func TestParseGoModRequest_InfoQuery_AcceptsQueriesRejectsMalformed(t *testing.T) {
	for _, p := range []string{
		"github.com/user/repo/@v/master.info",
		"github.com/user/repo/@v/v1.2.info",
		"github.com/user/repo/@v/0f11ee6f2e0f.info",
		"github.com/user/repo/@v/!feature-!x.info",
		"github.com/user/repo/@v/v2.0.0+incompatible.info",
	} {
		_, err := parseGoModRequest(p)
		assert.NoError(t, err, p)
	}
	for _, p := range []string{
		"github.com/user/repo/@v/b/v1.info",
		"github.com/user/repo/@v/b:v1.info",
		"github.com/user/repo/@v/Master.info",
		"github.com/user/repo/@v/.info",
	} {
		_, err := parseGoModRequest(p)
		require.Error(t, err, p)
		assert.True(t, errors.Is(err, errInvalidVersion), "%s: %v", p, err)
	}
}

// list and @latest carry no version; their module path is still checked
// (module.UnescapePath -> module.CheckPath), uppercase via !-escapes works.
func TestParseGoModRequest_ListAndLatest_ModulePathChecked(t *testing.T) {
	for _, p := range []string{"github.com/!burnt!sushi/toml/@v/list", "github.com/!burnt!sushi/toml/@latest"} {
		parsed, err := parseGoModRequest(p)
		require.NoError(t, err, p)
		assert.Equal(t, "github.com/BurntSushi/toml", parsed.modulePath)
	}
	for _, p := range []string{"github.com/BurntSushi/toml/@v/list", "github.com/BurntSushi/toml/@latest", "a:b/@v/list"} {
		_, err := parseGoModRequest(p)
		assert.Error(t, err, p)
	}
}
