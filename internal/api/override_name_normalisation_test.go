package api_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Override names are stored in canonical form (scanner.CanonicalPackageName)
// on every write path, and name comparisons against overrides use the same
// form, so a NuGet override created as `Newtonsoft.Json` matches a request or
// artifact spelled `newtonsoft.json` and vice versa.

func TestCreateProjectOverride_NuGetMixedCase_StoresLowercase(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	projectID := seedProject(t, svc, "nuget-case")

	resp := doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", projectID), map[string]string{
		"ecosystem": "nuget", "name": "Newtonsoft.Json", "scope": "package", "kind": "allow", "reason": "case test",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

	var name string
	require.NoError(t, db.Get(&name, `SELECT name FROM policy_overrides WHERE project_id = ?`, projectID))
	assert.Equal(t, "newtonsoft.json", name)
}

func TestCreateProjectOverride_PyPINonCanonical_StoresPEP503Name(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	projectID := seedProject(t, svc, "pypi-case")

	resp := doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", projectID), map[string]string{
		"ecosystem": "pypi", "name": "Strawberry_GraphQL", "scope": "package", "kind": "deny", "reason": "case test",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

	var name string
	require.NoError(t, db.Get(&name, `SELECT name FROM policy_overrides WHERE project_id = ?`, projectID))
	assert.Equal(t, "strawberry-graphql", name)
}

func TestHandleReleaseArtifact_NuGetMixedCaseArtifact_StoresLowercaseOverride(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "nuget:Contoso.Lib:1.0.0", "nuget", "Contoso.Lib", "1.0.0")
	insertQuarantinedStatus(t, db, "nuget:Contoso.Lib:1.0.0", "soft quarantine: verdict MALICIOUS meets block threshold")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/nuget:Contoso.Lib:1.0.0/release", map[string]any{"project_id": pid})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	var name string
	require.NoError(t, db.Get(&name, `SELECT name FROM policy_overrides WHERE project_id = ? AND kind = 'allow'`, pid))
	assert.Equal(t, "contoso.lib", name)
}

func TestHandleReleaseArtifact_NuGetMixedCaseArtifact_LowercaseDeny_Returns409(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "nuget:Contoso.Lib:1.0.0", "nuget", "Contoso.Lib", "1.0.0")
	insertQuarantinedStatus(t, db, "nuget:Contoso.Lib:1.0.0", "soft quarantine: verdict MALICIOUS meets block threshold")
	_, err := db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('nuget', 'contoso.lib', '', 'package', 'deny', ?, 'banned', 'test', ?, FALSE)`, pid, time.Now().UTC())
	require.NoError(t, err)

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/nuget:Contoso.Lib:1.0.0/release", map[string]any{"project_id": pid})
	assert.Equal(t, http.StatusConflict, resp.Code, "a lowercase DENY must block the release of a mixed-case NuGet artifact: %s", resp.Body.String())
}

func TestGetArtifact_NuGetMixedCaseArtifact_ListsLowercaseOverride(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "nuget:Contoso.Lib:1.0.0", "nuget", "Contoso.Lib", "1.0.0")
	_, err := db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('nuget', 'contoso.lib', '', 'package', 'allow', ?, 'ok', 'test', ?, FALSE)`, pid, time.Now().UTC())
	require.NoError(t, err)

	resp := doJSON(t, srv, http.MethodGet, "/api/v1/artifacts/nuget:Contoso.Lib:1.0.0", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), `"reason":"ok"`, "the artifact detail must list the override")

	resp = doJSON(t, srv, http.MethodGet, "/api/v1/artifacts?ecosystem=nuget", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), `"has_override":true`)
}
