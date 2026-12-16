package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/api"
	"github.com/cloudfieldcz/shieldoo-gate/internal/auth"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// listOverrideRow is the subset of a GET /api/v1/overrides row these tests read.
type listOverrideRow struct {
	ID           int64  `json:"id"`
	ProjectID    *int64 `json:"project_id"`
	ProjectLabel string `json:"project_label"`
	Name         string `json:"name"`
	Version      string `json:"version"`
	Scope        string `json:"scope"`
	Reason       string `json:"reason"`
	CreatedBy    string `json:"created_by"`
	Revoked      bool   `json:"revoked"`
}

type listOverridesResponse struct {
	Data  []listOverrideRow `json:"data"`
	Total int               `json:"total"`
}

func insertOverrideRow(t *testing.T, db *config.GateDB, projectID any, name, version, scope, reason, createdBy string, revoked bool) {
	t.Helper()
	_, err := db.Exec(
		`INSERT INTO policy_overrides (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, revoked)
		 VALUES ('pypi', ?, ?, ?, ?, 'allow', ?, ?, ?, ?)`,
		name, version, scope, projectID, reason, createdBy, time.Now().UTC(), revoked)
	require.NoError(t, err)
}

func listOverrides(t *testing.T, srv *api.Server, query string) listOverridesResponse {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/overrides"+query, nil)
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out listOverridesResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

func TestHandleListOverrides_ProjectRows_IncludeProjectLabel(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertOverrideRow(t, db, pid, "requests", "2.32.3", "version", "fp", "alice@example.com", false)

	out := listOverrides(t, srv, "")
	require.Len(t, out.Data, 1)
	assert.Equal(t, "team-a", out.Data[0].ProjectLabel)
	require.NotNil(t, out.Data[0].ProjectID)
	assert.Equal(t, pid, *out.Data[0].ProjectID)
	assert.Equal(t, "alice@example.com", out.Data[0].CreatedBy)
}

func TestHandleListOverrides_FilterByProjectLabel_ReturnsOnlyThatProject(t *testing.T) {
	srv, db := newTestServer(t)
	a := insertProjectRow(t, db, "team-a")
	b := insertProjectRow(t, db, "team-b")
	insertOverrideRow(t, db, a, "requests", "1.0", "version", "fp a", "alice", false)
	insertOverrideRow(t, db, b, "requests", "1.0", "version", "fp b", "bob", false)
	insertOverrideRow(t, db, b, "flask", "", "package", "fp b2", "bob", false)

	out := listOverrides(t, srv, "?project=team-b")
	assert.Equal(t, 2, out.Total)
	require.Len(t, out.Data, 2)
	for _, row := range out.Data {
		assert.Equal(t, "team-b", row.ProjectLabel)
	}

	out = listOverrides(t, srv, "?project=nope")
	assert.Equal(t, 0, out.Total)
	assert.Empty(t, out.Data)
}

// Regression for #389: python-jose was listed twice. Migration 036 copied the
// global 'manual release' row into the project, and the list had no project
// column, so the global row and its project copy looked identical. After
// migration 041 the global row is revoked; the active list shows one row per
// project, each with its project label, and the project join never
// multiplies rows.
func TestHandleListOverrides_GlobalRowAndProjectCopy_ActiveListShowsOneRowPerProject(t *testing.T) {
	srv, db := newTestServer(t)
	a := insertProjectRow(t, db, "team-a")
	b := insertProjectRow(t, db, "team-b")
	insertOverrideRow(t, db, nil, "python-jose", "3.3.0", "version", "manual release (revoked by migration 041: overrides are per project now)", "alice", true)
	insertOverrideRow(t, db, a, "python-jose", "3.3.0", "version", "manual release (auto-added to this project by migration 041)", "alice", false)
	insertOverrideRow(t, db, b, "python-jose", "3.3.0", "version", "manual release (auto-added to this project by migration 041)", "alice", false)

	out := listOverrides(t, srv, "?active=true")
	assert.Equal(t, 2, out.Total)
	require.Len(t, out.Data, 2)
	labels := []string{out.Data[0].ProjectLabel, out.Data[1].ProjectLabel}
	assert.ElementsMatch(t, []string{"team-a", "team-b"}, labels)

	out = listOverrides(t, srv, "?active=true&project=team-a")
	assert.Equal(t, 1, out.Total)
	require.Len(t, out.Data, 1)
	assert.Equal(t, "python-jose", out.Data[0].Name)

	// The full list keeps the revoked legacy row, which has no project label.
	out = listOverrides(t, srv, "")
	assert.Equal(t, 3, out.Total)
	require.Len(t, out.Data, 3)
	var legacy int
	for _, row := range out.Data {
		if row.ProjectID == nil {
			legacy++
			assert.Empty(t, row.ProjectLabel)
			assert.True(t, row.Revoked)
		}
	}
	assert.Equal(t, 1, legacy)
}

func TestHandleCreateOverride_AuthenticatedUser_RecordsCreatedBy(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")

	body := fmt.Sprintf(`{"project_id":%d,"ecosystem":"pypi","name":"requests","version":"2.32.3","scope":"version","reason":"fp"}`, pid)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/overrides", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(auth.ContextWithUser(req.Context(), &auth.UserInfo{Email: "carol@example.com"}))
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	var createdBy string
	require.NoError(t, db.QueryRow(`SELECT created_by FROM policy_overrides WHERE name = 'requests'`).Scan(&createdBy))
	assert.Equal(t, "carol@example.com", createdBy)
}

func TestHandleCreateArtifactOverride_AuthenticatedUser_RecordsCreatedBy(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:requests:2.32.3", "pypi", "requests", "2.32.3")

	body := fmt.Sprintf(`{"project_id":%d,"reason":"fp"}`, pid)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/artifacts/pypi:requests:2.32.3/override", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(auth.ContextWithUser(req.Context(), &auth.UserInfo{Email: "dave@example.com"}))
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	var createdBy string
	require.NoError(t, db.QueryRow(`SELECT created_by FROM policy_overrides WHERE name = 'requests'`).Scan(&createdBy))
	assert.Equal(t, "dave@example.com", createdBy)
}

func TestHandleCreateOverride_NoUser_RecordsAPI(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	resp := doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"project_id": pid, "ecosystem": "pypi", "name": "requests", "version": "2.32.3", "scope": "version", "reason": "fp",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var createdBy string
	require.NoError(t, db.QueryRow(`SELECT created_by FROM policy_overrides WHERE name = 'requests'`).Scan(&createdBy))
	assert.Equal(t, "api", createdBy)
}

func TestHandleGetArtifact_UsageRows_ReturnsUsedByProjects(t *testing.T) {
	srv, db := newTestServer(t)
	a := insertProjectRow(t, db, "team-a")
	b := insertProjectRow(t, db, "team-b")
	insertProjectRow(t, db, "team-c") // never pulled the artifact
	insertTestArtifact(t, db, "pypi:requests:2.32.3", "pypi", "requests", "2.32.3")
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO artifact_project_usage (artifact_id, project_id, first_used_at, last_used_at, use_count)
		VALUES ('pypi:requests:2.32.3', ?, ?, ?, 1), ('pypi:requests:2.32.3', ?, ?, ?, 5)`,
		a, now.Add(-2*time.Hour), now.Add(-time.Hour), b, now.Add(-time.Hour), now)
	require.NoError(t, err)

	resp := doJSON(t, srv, http.MethodGet, "/api/v1/artifacts/pypi:requests:2.32.3", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var body struct {
		UsedByProjects []struct {
			ID    int64  `json:"id"`
			Label string `json:"label"`
		} `json:"used_by_projects"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	require.Len(t, body.UsedByProjects, 2)
	// Most recently used first.
	assert.Equal(t, "team-b", body.UsedByProjects[0].Label)
	assert.Equal(t, b, body.UsedByProjects[0].ID)
	assert.Equal(t, "team-a", body.UsedByProjects[1].Label)
}

func TestHandleGetArtifact_NoUsage_ReturnsEmptyUsedByProjects(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:requests:2.32.3", "pypi", "requests", "2.32.3")
	resp := doJSON(t, srv, http.MethodGet, "/api/v1/artifacts/pypi:requests:2.32.3", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	assert.Equal(t, []any{}, body["used_by_projects"])
}

func TestHandleGetArtifact_DisabledProjectUsage_OmittedFromUsedByProjects(t *testing.T) {
	srv, db := newTestServer(t)
	a := insertProjectRow(t, db, "team-a")
	off := insertProjectRow(t, db, "team-off")
	_, err := db.Exec(`UPDATE projects SET enabled = 0 WHERE id = ?`, off)
	require.NoError(t, err)
	insertTestArtifact(t, db, "pypi:requests:2.32.3", "pypi", "requests", "2.32.3")
	now := time.Now().UTC()
	_, err = db.Exec(`INSERT INTO artifact_project_usage (artifact_id, project_id, first_used_at, last_used_at, use_count)
		VALUES ('pypi:requests:2.32.3', ?, ?, ?, 1), ('pypi:requests:2.32.3', ?, ?, ?, 1)`,
		a, now, now, off, now, now.Add(time.Minute))
	require.NoError(t, err)

	resp := doJSON(t, srv, http.MethodGet, "/api/v1/artifacts/pypi:requests:2.32.3", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var body struct {
		UsedByProjects []struct {
			Label string `json:"label"`
		} `json:"used_by_projects"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	require.Len(t, body.UsedByProjects, 1)
	assert.Equal(t, "team-a", body.UsedByProjects[0].Label)
}
