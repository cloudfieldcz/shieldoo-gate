package policy_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// Override lookups normalise the request name the same way override writes
// do (scanner.CanonicalPackageName): NuGet ids are case-insensitive, PyPI
// follows PEP 503, npm stays case-sensitive.

func TestEngine_HasOverride_NuGetMixedCaseRequest_MatchesLowercasedOverride(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	id := insertTestOverride(t, db, "nuget", "newtonsoft.json", "", "package", "allow", &projectID)
	engine := policy.NewEngine(policy.EngineConfig{}, db)

	got, ok := engine.HasOverride(withProject(context.Background(), projectID, "acme"), scanner.EcosystemNuGet, "Newtonsoft.Json", "")
	assert.True(t, ok, "NuGet ids are case-insensitive")
	assert.Equal(t, id, got)
}

func TestEngine_HasOverride_NuGetLegacyMixedCaseRow_StillMatches(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	id := insertTestOverride(t, db, "nuget", "Newtonsoft.Json", "13.0.1", "version", "allow", &projectID)
	engine := policy.NewEngine(policy.EngineConfig{}, db)

	got, ok := engine.HasOverride(withProject(context.Background(), projectID, "acme"), scanner.EcosystemNuGet, "newtonsoft.json", "13.0.1")
	assert.True(t, ok, "a row stored before names were normalised must keep matching")
	assert.Equal(t, id, got)
}

func TestEngine_HasOverride_NuGetMixedCaseDeny_WinsOverAllow(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	insertTestOverride(t, db, "nuget", "newtonsoft.json", "", "package", "allow", &projectID)
	insertTestOverride(t, db, "nuget", "newtonsoft.json", "", "package", "deny", &projectID)
	engine := policy.NewEngine(policy.EngineConfig{}, db)

	_, ok := engine.HasOverride(withProject(context.Background(), projectID, "acme"), scanner.EcosystemNuGet, "NEWTONSOFT.JSON", "")
	assert.False(t, ok, "DENY must win regardless of the request's casing")
}

func TestEngine_HasOverride_PyPINonCanonicalRequest_MatchesCanonicalOverride(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	id := insertTestOverride(t, db, "pypi", "strawberry-graphql", "", "package", "allow", &projectID)
	engine := policy.NewEngine(policy.EngineConfig{}, db)

	got, ok := engine.HasOverride(withProject(context.Background(), projectID, "acme"), scanner.EcosystemPyPI, "Strawberry_GraphQL", "")
	assert.True(t, ok, "PyPI names are compared in PEP 503 form")
	assert.Equal(t, id, got)
}

func TestEngine_HasOverride_NPMDifferentCase_DoesNotMatch(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	insertTestOverride(t, db, "npm", "left-pad", "", "package", "allow", &projectID)
	engine := policy.NewEngine(policy.EngineConfig{}, db)

	_, ok := engine.HasOverride(withProject(context.Background(), projectID, "acme"), scanner.EcosystemNPM, "Left-Pad", "")
	assert.False(t, ok, "npm names are case-sensitive")
}

func TestEngine_Evaluate_NamespacedNuGetMixedCaseDeny_Blocks(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	insertTestOverride(t, db, "nuget__corp", "Corp.Lib", "", "package", "deny", &projectID)
	engine := policy.NewEngine(policy.EngineConfig{BlockIfVerdict: scanner.VerdictMalicious, MinimumConfidence: 0.7}, db)

	artifact := scanner.Artifact{Ecosystem: "nuget__corp", Name: "corp.lib", Version: "1.0.0"}
	res := engine.Evaluate(withProject(context.Background(), projectID, "acme"), artifact, []scanner.ScanResult{{Verdict: scanner.VerdictClean, Confidence: 1}})
	assert.Equal(t, policy.ActionBlock, res.Action, "a DENY on an extra NuGet index must match the lowercased request name")
	assert.Equal(t, policy.OverrideKindDeny, res.OverrideKind)
}

func TestEngine_HasOverride_NamespacedPyPINonCanonicalRequest_Matches(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	id := insertTestOverride(t, db, "pypi__corp", "foo-bar", "", "package", "allow", &projectID)
	engine := policy.NewEngine(policy.EngineConfig{}, db)

	got, ok := engine.HasOverride(withProject(context.Background(), projectID, "acme"), "pypi__corp", "Foo_Bar", "")
	assert.True(t, ok, "PEP 503 applies on an extra PyPI index too")
	assert.Equal(t, id, got)
}

// The cache-hit gate resolves the override from the stored artifact row; a
// mixed-case NuGet DENY must still win there.
func TestEngine_LookupOverrideForArtifact_NuGetMixedCaseDeny_Matches(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	denyID := insertTestOverride(t, db, "nuget", "Contoso.Lib", "", "package", "deny", &projectID)
	_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES ('nuget:contoso.lib:1.0.0', 'nuget', 'contoso.lib', '1.0.0', '', 'x', 1, ?, ?, '/x')`, time.Now().UTC(), time.Now().UTC())
	require.NoError(t, err)
	engine := policy.NewEngine(policy.EngineConfig{}, db)

	hit, ok := engine.LookupOverrideForArtifact(withProject(context.Background(), projectID, "acme"), "nuget:contoso.lib:1.0.0")
	require.True(t, ok)
	assert.Equal(t, policy.OverrideKindDeny, hit.Kind)
	assert.Equal(t, denyID, hit.ID)
}

// Refs #406: NuGet versions are case-insensitive. The adapter requests the
// lowercase flat-container form; a version-scoped override typed as
// `2.0.0-RC1` (or a legacy row stored that way) must still match.
func TestEngine_HasOverride_NuGetVersionRCCasing_Matches(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	canonical := insertTestOverride(t, db, "nuget", "foo.lib", "2.0.0-rc1", "version", "allow", &projectID)
	legacy := insertTestOverride(t, db, "nuget__corp", "corp.lib", "3.0.0-RC2", "version", "allow", &projectID)
	engine := policy.NewEngine(policy.EngineConfig{}, db)
	ctx := withProject(context.Background(), projectID, "acme")

	got, ok := engine.HasOverride(ctx, scanner.EcosystemNuGet, "Foo.Lib", "2.0.0-RC1")
	assert.True(t, ok, "mixed-case request version must match the canonical override")
	assert.Equal(t, canonical, got)

	got, ok = engine.HasOverride(ctx, scanner.Ecosystem("nuget__corp"), "corp.lib", "3.0.0-rc2")
	assert.True(t, ok, "a legacy mixed-case override version must match the lowercase request")
	assert.Equal(t, legacy, got)
}

func TestEngine_HasOverride_NPMVersionDifferentCase_DoesNotMatch(t *testing.T) {
	db := setupTestDB(t)
	projectID := insertTestProject(t, db, "acme")
	insertTestOverride(t, db, "npm", "lodash", "1.0.0-RC1", "version", "allow", &projectID)
	engine := policy.NewEngine(policy.EngineConfig{}, db)

	_, ok := engine.HasOverride(withProject(context.Background(), projectID, "acme"), scanner.EcosystemNPM, "lodash", "1.0.0-rc1")
	assert.False(t, ok, "npm versions stay case-sensitive")
}
