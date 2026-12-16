package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// seedProjectComponent creates an enabled component in projectID with the
// given package inventory and returns its id.
func seedProjectComponent(t *testing.T, db *config.GateDB, projectID int64, name string, pkgs ...component.PackageRef) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO components (project_id, name, display_name, ecosystem) VALUES (?, ?, ?, 'pypi')`,
		projectID, name, name+" display")
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	require.NoError(t, component.NewStore(db).ReplaceComponentPackages(context.Background(), id, pkgs))
	return id
}

func insertCVEIgnore(t *testing.T, db *config.GateDB, componentID int64, cve, pkg, version string, revoked bool) {
	t.Helper()
	var revokedAt any
	if revoked {
		revokedAt = time.Now().UTC()
	}
	var ver any
	if version != "" {
		ver = version
	}
	_, err := db.Exec(`INSERT INTO cve_ignores (component_id, cve_id, package_name, package_version, reason, created_by_email, created_at, revoked_at)
		VALUES (?, ?, ?, ?, 'not reachable', 'bob@example.com', ?, ?)`,
		componentID, cve, pkg, ver, time.Now().UTC(), revokedAt)
	require.NoError(t, err)
}

type componentsRow struct {
	ID         int64                    `json:"id"`
	Name       string                   `json:"name"`
	Components []component.ComponentRef `json:"components"`
}

func componentNames(refs []component.ComponentRef) []string {
	out := []string{}
	for _, c := range refs {
		out = append(out, c.Name)
	}
	return out
}

func TestHandleListOverrides_Components_OnlyOwningProject(t *testing.T) {
	srv, db := newTestServer(t)
	a := insertProjectRow(t, db, "team-a")
	b := insertProjectRow(t, db, "team-b")
	seedProjectComponent(t, db, a, "api", component.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.32.3"})
	seedProjectComponent(t, db, b, "worker", component.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.32.3"})
	seedProjectComponent(t, db, a, "batch", component.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.0.0"})
	insertOverrideRow(t, db, a, "requests", "2.32.3", "version", "fp", "alice@example.com", false)
	insertOverrideRow(t, db, a, "requests", "", "package", "fp", "alice@example.com", false)
	insertOverrideRow(t, db, a, "flask", "", "package", "fp", "alice@example.com", false)

	rec := doRequest(t, srv, http.MethodGet, "/api/v1/overrides?project=team-a", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		Data []struct {
			componentsRow
			Scope string `json:"scope"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	got := map[string][]string{}
	for _, r := range body.Data {
		require.NotNil(t, r.Components, "components must be an array, never null")
		got[r.Name+"/"+r.Scope] = componentNames(r.Components)
		for _, c := range r.Components {
			assert.Equal(t, a, c.ProjectID, "only components of the owning project")
		}
	}
	assert.Equal(t, []string{"api"}, got["requests/version"], "version scope matches the exact version")
	assert.ElementsMatch(t, []string{"api", "batch"}, got["requests/package"], "package scope matches any version")
	assert.Empty(t, got["flask/package"])
}

func TestHandleListProjectOverrides_IncludesComponents(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	pid := seedProject(t, svc, "acme")
	seedProjectComponent(t, db, pid, "web", component.PackageRef{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"})
	resp := doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", pid),
		map[string]string{"ecosystem": "npm", "name": "left-pad", "scope": "package", "kind": "allow", "reason": "ok"})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

	rec := doRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/projects/%d/overrides", pid), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		Items []componentsRow `json:"items"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Len(t, body.Items, 1)
	assert.Equal(t, []string{"web"}, componentNames(body.Items[0].Components))
}

type exceptionsResponse struct {
	ProjectID    int64  `json:"project_id"`
	ProjectLabel string `json:"project_label"`
	Overrides    []struct {
		componentsRow
		Revoked   bool   `json:"revoked"`
		CreatedBy string `json:"created_by"`
	} `json:"overrides"`
	CVEIgnores []struct {
		ID                   int64  `json:"id"`
		ComponentID          int64  `json:"component_id"`
		ComponentName        string `json:"component_name"`
		ComponentDisplayName string `json:"component_display_name"`
		ComponentEnabled     bool   `json:"component_enabled"`
		CVEID                string `json:"cve_id"`
		PackageName          string `json:"package_name"`
		PackageVersion       string `json:"package_version"`
		Reason               string `json:"reason"`
		CreatedByEmail       string `json:"created_by_email"`
	} `json:"cve_ignores"`
}

func TestHandleGetProjectExceptions_ReturnsActiveOverridesAndIgnores(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	pid := seedProject(t, svc, "acme")
	other := seedProject(t, svc, "other")
	web := seedProjectComponent(t, db, pid, "web", component.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.32.3"})
	otherComp := seedProjectComponent(t, db, other, "svc")

	insertOverrideRow(t, db, pid, "requests", "", "package", "fp", "alice@example.com", false)
	insertOverrideRow(t, db, pid, "flask", "", "package", "old", "alice@example.com", true) // revoked: hidden
	insertOverrideRow(t, db, other, "django", "", "package", "fp", "carol@example.com", false)
	insertCVEIgnore(t, db, web, "CVE-2024-0001", "requests", "2.32.3", false)
	insertCVEIgnore(t, db, web, "CVE-2024-0002", "requests", "", true) // revoked: hidden
	insertCVEIgnore(t, db, otherComp, "CVE-2024-0003", "django", "", false)

	rec := doRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/projects/%d/exceptions", pid), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body exceptionsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))

	assert.Equal(t, pid, body.ProjectID)
	assert.Equal(t, "acme", body.ProjectLabel)
	require.Len(t, body.Overrides, 1)
	assert.Equal(t, "requests", body.Overrides[0].Name)
	assert.Equal(t, "alice@example.com", body.Overrides[0].CreatedBy)
	assert.Equal(t, []string{"web"}, componentNames(body.Overrides[0].Components))

	require.Len(t, body.CVEIgnores, 1)
	ig := body.CVEIgnores[0]
	assert.Equal(t, "CVE-2024-0001", ig.CVEID)
	assert.Equal(t, web, ig.ComponentID)
	assert.Equal(t, "web", ig.ComponentName)
	assert.Equal(t, "web display", ig.ComponentDisplayName)
	assert.Equal(t, "2.32.3", ig.PackageVersion)
	assert.Equal(t, "bob@example.com", ig.CreatedByEmail)
	assert.True(t, ig.ComponentEnabled)
}

func TestHandleGetProjectExceptions_ExpiredIgnore_Hidden(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	pid := seedProject(t, svc, "acme")
	web := seedProjectComponent(t, db, pid, "web")
	insertCVEIgnore(t, db, web, "CVE-2024-0001", "requests", "", false)
	insertCVEIgnore(t, db, web, "CVE-2024-0002", "requests", "", false)
	_, err := db.Exec(`UPDATE cve_ignores SET expires_at = ? WHERE cve_id = 'CVE-2024-0002'`,
		time.Now().UTC().Add(-time.Minute))
	require.NoError(t, err)

	rec := doRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/projects/%d/exceptions", pid), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body exceptionsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Len(t, body.CVEIgnores, 1)
	assert.Equal(t, "CVE-2024-0001", body.CVEIgnores[0].CVEID)
}

func TestHandleGetProjectExceptions_DisabledComponent_IgnoreMarkedNotHidden(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	pid := seedProject(t, svc, "acme")
	old := seedProjectComponent(t, db, pid, "legacy")
	insertCVEIgnore(t, db, old, "CVE-2024-0009", "urllib3", "", false)
	_, err := db.Exec(`UPDATE components SET enabled = FALSE WHERE id = ?`, old)
	require.NoError(t, err)

	rec := doRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/projects/%d/exceptions", pid), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body exceptionsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Len(t, body.CVEIgnores, 1)
	assert.Equal(t, "CVE-2024-0009", body.CVEIgnores[0].CVEID)
	assert.False(t, body.CVEIgnores[0].ComponentEnabled)
}

func TestHandleGetProjectExceptions_Empty_ReturnsEmptyArrays(t *testing.T) {
	srv, _, svc := newTestServerWithProjects(t)
	pid := seedProject(t, svc, "acme")

	rec := doRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/projects/%d/exceptions", pid), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.JSONEq(t, `{"project_id":`+fmt.Sprint(pid)+`,"project_label":"acme","overrides":[],"cve_ignores":[]}`, rec.Body.String())
}

func TestHandleGetProjectExceptions_UnknownProject_Returns404(t *testing.T) {
	srv, _, _ := newTestServerWithProjects(t)
	rec := doRequest(t, srv, http.MethodGet, "/api/v1/projects/9999/exceptions", nil)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}
