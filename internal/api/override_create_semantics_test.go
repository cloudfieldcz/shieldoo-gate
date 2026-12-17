package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

func countOverrideCreatedAudit(t *testing.T, db *config.GateDB, projectID int64) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE event_type = 'OVERRIDE_CREATED' AND project_id = ?`, projectID).Scan(&n))
	return n
}

// POST /overrides returns the existing active override on the same key: the
// stored reason, created=false, and no second OVERRIDE_CREATED audit row.
func TestHandleCreateOverride_Duplicate_ReturnsExistingWithoutAudit(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team")
	body := map[string]any{"project_id": pid, "ecosystem": "npm", "name": "axois", "scope": "package", "kind": "allow", "reason": "first"}

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/overrides", body)
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var first map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &first))
	assert.Equal(t, true, first["created"])

	body["reason"] = "second"
	resp = doJSON(t, srv, http.MethodPost, "/api/v1/overrides", body)
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var second map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &second))
	assert.Equal(t, first["id"], second["id"])
	assert.Equal(t, false, second["created"])
	assert.Equal(t, "first", second["reason"], "the stored reason, not the request's")
	assert.Equal(t, 1, countOverrideCreatedAudit(t, db, pid))
}

func TestHandleCreateArtifactOverride_Duplicate_ReturnsExistingWithoutAudit(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team")
	insertTestArtifact(t, db, "pypi:requests:2.32.3", "pypi", "requests", "2.32.3")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:requests:2.32.3/override", map[string]any{"project_id": pid, "reason": "fp one"})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	resp = doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:requests:2.32.3/override", map[string]any{"project_id": pid, "reason": "fp two"})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var out map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &out))
	assert.Equal(t, false, out["created"])
	assert.Equal(t, "fp one", out["reason"])
	assert.Equal(t, 1, countOverrideCreatedAudit(t, db, pid))
}

func TestCreateProjectOverride_PastExpiresAt_Returns400(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	pid := seedProject(t, svc, "team")

	resp := doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", pid), map[string]string{
		"ecosystem": "npm", "name": "left-pad", "scope": "package", "kind": "deny", "reason": "x",
		"expires_at": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
	})
	assert.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())
	assert.Equal(t, 0, countOverrides(t, db, pid))
}

func TestCreateOverrides_UnknownEcosystem_Returns400(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	pid := seedProject(t, svc, "team")
	for _, eco := range []string{"pip", "", "pypi__", "pypi__Corp_X", "cargo"} {
		resp := doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", pid), map[string]string{
			"ecosystem": eco, "name": "left-pad", "scope": "package", "kind": "deny", "reason": "x",
		})
		assert.Equal(t, http.StatusBadRequest, resp.Code, "project path %q: %s", eco, resp.Body.String())
		resp = doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
			"project_id": pid, "ecosystem": eco, "name": "left-pad", "scope": "package", "kind": "deny", "reason": "x",
		})
		assert.Equal(t, http.StatusBadRequest, resp.Code, "global path %q: %s", eco, resp.Body.String())
	}
	assert.Equal(t, 0, countOverrides(t, db, pid))
}

// "PyPI" was stored verbatim and never matched an artifact (a dead DENY).
func TestCreateOverrides_MixedCaseEcosystem_StoredCanonical(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	pid := seedProject(t, svc, "team")
	resp := doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", pid), map[string]string{
		"ecosystem": "PyPI", "name": "Requests", "scope": "package", "kind": "deny", "reason": "x",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	resp = doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"project_id": pid, "ecosystem": "NPM", "name": "left-pad", "scope": "package", "kind": "deny", "reason": "x",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var ecos []string
	require.NoError(t, db.Select(&ecos, `SELECT ecosystem FROM policy_overrides WHERE project_id = ? ORDER BY ecosystem`, pid))
	assert.Equal(t, []string{"npm", "pypi"}, ecos)
}
