package policy_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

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
