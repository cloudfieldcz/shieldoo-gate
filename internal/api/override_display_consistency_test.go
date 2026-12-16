package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Refs #405: override display consistency.

func TestHandleGetArtifact_ActiveOverride_SetsHasOverride(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
	_, err := db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('pypi', 'evil', '0.1.0', 'version', 'allow', ?, 'fp', 'test', ?, FALSE)`, pid, time.Now().UTC())
	require.NoError(t, err)

	resp := doJSON(t, srv, http.MethodGet, "/api/v1/artifacts/pypi:evil:0.1.0", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var body struct {
		HasOverride bool `json:"has_override"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	assert.True(t, body.HasOverride)
}

func TestHandleGetArtifact_NoOverride_HasOverrideFalse(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:clean:0.1.0", "pypi", "clean", "0.1.0")

	resp := doJSON(t, srv, http.MethodGet, "/api/v1/artifacts/pypi:clean:0.1.0", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), `"has_override":false`)
}

// A NuGet artifact stored as `Contoso.Lib` and its package-scope override
// stored as `contoso.lib` are one package: the project pane shows one row.
func TestListProjectArtifacts_NuGetMixedCasePulledAndOverride_SingleRow(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	projectID := seedProject(t, svc, "nuget-pane")
	now := time.Now().UTC()

	insertTestArtifact(t, db, "nuget:Contoso.Lib:1.0.0", "nuget", "Contoso.Lib", "1.0.0")
	_, err := db.Exec(`INSERT INTO artifact_project_usage (project_id, artifact_id, first_used_at, last_used_at, use_count)
		VALUES (?, ?, ?, ?, 3)`, projectID, "nuget:Contoso.Lib:1.0.0", now, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('nuget', 'contoso.lib', '1.0.0', 'version', 'allow', ?, 'ok', 'test', ?, FALSE)`, projectID, now)
	require.NoError(t, err)

	resp := doRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/projects/%d/artifacts", projectID), nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var list struct {
		Artifacts []map[string]any `json:"artifacts"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &list))
	require.Len(t, list.Artifacts, 1, resp.Body.String())
	row := list.Artifacts[0]
	assert.Equal(t, "WHITELISTED", row["decision"])
	assert.Equal(t, "nuget:Contoso.Lib:1.0.0", row["id"], "the pulled artifact id is kept")
	assert.EqualValues(t, 3, row["use_count"])
}

func TestListProjectArtifacts_NuGetMixedCasePackageScope_AbsorbsVersionRow(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	projectID := seedProject(t, svc, "nuget-pkg")
	now := time.Now().UTC()

	insertTestArtifact(t, db, "nuget:Contoso.Lib:1.0.0", "nuget", "Contoso.Lib", "1.0.0")
	_, err := db.Exec(`INSERT INTO artifact_project_usage (project_id, artifact_id, first_used_at, last_used_at, use_count)
		VALUES (?, ?, ?, ?, 1)`, projectID, "nuget:Contoso.Lib:1.0.0", now, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('nuget', 'contoso.lib', '', 'package', 'deny', ?, 'banned', 'test', ?, FALSE)`, projectID, now)
	require.NoError(t, err)

	resp := doRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/projects/%d/artifacts", projectID), nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var list struct {
		Artifacts []map[string]any `json:"artifacts"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &list))
	require.Len(t, list.Artifacts, 1, resp.Body.String())
	assert.Equal(t, "BLACKLISTED", list.Artifacts[0]["decision"])
}

// A legacy NuGet override stored as `Contoso.Lib` (before names were
// canonicalised) and a new `contoso.lib` request are the same override: the
// create endpoint answers 409, not a second active row.
func TestCreateProjectOverride_NuGetLegacyMixedCaseActive_Returns409(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	projectID := seedProject(t, svc, "nuget-dup")
	_, err := db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('nuget', 'Contoso.Lib', '', 'package', 'allow', ?, 'legacy', 'test', ?, FALSE)`, projectID, time.Now().UTC())
	require.NoError(t, err)

	resp := doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", projectID), map[string]string{
		"ecosystem": "nuget", "name": "contoso.lib", "scope": "package", "kind": "allow", "reason": "again",
	})
	assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())

	var n int
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM policy_overrides WHERE project_id = ? AND revoked = FALSE`, projectID))
	assert.Equal(t, 1, n)
}

// The unique index itself rejects a case-variant NuGet duplicate, also for a
// namespaced `nuget__<index>` ecosystem, but leaves npm case-sensitive.
func TestUniqueActiveOverrideIndex_NuGetCaseVariant_Rejected(t *testing.T) {
	_, db := newTestServer(t)
	pid := insertProjectRow(t, db, "idx")
	ins := `INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES (?, ?, '', 'package', 'allow', ?, 'r', 'test', ?, FALSE)`
	now := time.Now().UTC()

	for _, eco := range []string{"nuget", "nuget__corp"} {
		_, err := db.Exec(ins, eco, "Contoso.Lib", pid, now)
		require.NoError(t, err)
		_, err = db.Exec(ins, eco, "contoso.lib", pid, now)
		assert.Error(t, err, "%s: case-variant duplicate must violate the unique index", eco)
	}

	_, err := db.Exec(ins, "npm", "LeftPad", pid, now)
	require.NoError(t, err)
	_, err = db.Exec(ins, "npm", "leftpad", pid, now)
	assert.NoError(t, err, "npm names are case-sensitive")
}

// Non-ASCII NuGet / PyPI names are rejected: Go and SQL fold case
// differently outside ASCII (PostgreSQL LOWER is Unicode-aware), so such a
// name could match differently in the engine and in the unique index.
func TestCreateProjectOverride_NonASCIINuGetName_Returns400(t *testing.T) {
	srv, _, svc := newTestServerWithProjects(t)
	projectID := seedProject(t, svc, "nonascii")
	for _, eco := range []string{"nuget", "pypi"} {
		resp := doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", projectID), map[string]string{
			"ecosystem": eco, "name": "Kestrel.Lib", "scope": "package", "kind": "allow", "reason": "x",
		})
		assert.Equal(t, http.StatusBadRequest, resp.Code, "%s: %s", eco, resp.Body.String())
	}
}

func TestCreateOverride_NonASCIINuGetName_Returns400(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "nonascii-global")
	resp := doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"ecosystem": "nuget", "name": "Kestrel.Lib", "scope": "package", "kind": "allow", "reason": "x", "project_id": pid,
	})
	assert.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())
}
