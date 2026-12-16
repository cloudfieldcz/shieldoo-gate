package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// seedComponentInventory creates an enabled component in the default project
// and stores the given package inventory for it.
func seedComponentInventory(t *testing.T, db *config.GateDB, name string, pkgs ...component.PackageRef) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO components (project_id, name, ecosystem) VALUES (1, ?, 'pypi')`, name)
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	publishInventory(t, db, id, pkgs)
	return id
}

type listedArtifact struct {
	ID         string                   `json:"id"`
	Components []component.ComponentRef `json:"components"`
}

func listArtifacts(t *testing.T, router http.Handler, query string) (int, []listedArtifact, int) {
	t.Helper()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/artifacts"+query, nil))
	if rec.Code != http.StatusOK {
		return rec.Code, nil, 0
	}
	var body struct {
		Data  []listedArtifact `json:"data"`
		Total int              `json:"total"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&body))
	return rec.Code, body.Data, body.Total
}

func TestHandleListArtifacts_ScannedComponents_ReturnsComponentsPerArtifact(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:requests:2.31.0", "pypi", "requests", "2.31.0")
	insertTestArtifact(t, db, "pypi:flask:3.0.0", "pypi", "flask", "3.0.0")
	insertTestArtifact(t, db, "nuget:newtonsoft.json:13.0.3", "nuget", "Newtonsoft.Json", "13.0.3")

	seedComponentInventory(t, db, "api",
		component.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"},
		component.PackageRef{Ecosystem: "nuget", Name: "newtonsoft.json", Version: "13.0.3"})
	seedComponentInventory(t, db, "worker",
		component.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"},
		component.PackageRef{Ecosystem: "pypi", Name: "flask", Version: "2.0.0"}) // other version

	code, items, _ := listArtifacts(t, srv.Routes(), "")
	require.Equal(t, http.StatusOK, code)
	got := map[string][]string{}
	for _, it := range items {
		for _, c := range it.Components {
			got[it.ID] = append(got[it.ID], c.Name)
			assert.Equal(t, "default", c.ProjectLabel)
		}
	}
	assert.Equal(t, []string{"api", "worker"}, got["pypi:requests:2.31.0"])
	assert.Equal(t, []string{"api"}, got["nuget:newtonsoft.json:13.0.3"], "name match is case-insensitive")
	assert.Empty(t, got["pypi:flask:3.0.0"], "version must match exactly")
}

func TestHandleListArtifacts_FilterByComponent_ReturnsOnlyItsArtifacts(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:requests:2.31.0", "pypi", "requests", "2.31.0")
	insertTestArtifact(t, db, "pypi:flask:3.0.0", "pypi", "flask", "3.0.0")
	insertTestArtifact(t, db, "nuget:newtonsoft.json:13.0.3", "nuget", "Newtonsoft.Json", "13.0.3")

	apiID := seedComponentInventory(t, db, "api",
		component.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"},
		component.PackageRef{Ecosystem: "nuget", Name: "newtonsoft.json", Version: "13.0.3"})
	seedComponentInventory(t, db, "worker",
		component.PackageRef{Ecosystem: "pypi", Name: "flask", Version: "3.0.0"})

	code, items, total := listArtifacts(t, srv.Routes(), "?component_id="+jsonInt(apiID))
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, 2, total)
	ids := []string{}
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	assert.ElementsMatch(t, []string{"pypi:requests:2.31.0", "nuget:newtonsoft.json:13.0.3"}, ids)
}

func TestHandleListArtifacts_InvalidComponentID_Returns400(t *testing.T) {
	srv, _ := newTestServer(t)
	code, _, _ := listArtifacts(t, srv.Routes(), "?component_id=abc")
	assert.Equal(t, http.StatusBadRequest, code)
}

func TestHandleListArtifacts_NoScans_OmitsComponents(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:requests:2.31.0", "pypi", "requests", "2.31.0")

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/artifacts", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), `"components"`)
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestHandleListArtifacts_FilterByDisabledComponent_ReturnsEmpty(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:requests:2.31.0", "pypi", "requests", "2.31.0")
	id := seedComponentInventory(t, db, "retired",
		component.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"})
	_, err := db.Exec(`UPDATE components SET enabled = FALSE WHERE id = ?`, id)
	require.NoError(t, err)

	code, items, total := listArtifacts(t, srv.Routes(), "?component_id="+jsonInt(id))
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, 0, total)
	assert.Empty(t, items)
}

// publishInventory stores pkgs as the inventory of a fresh finished scan run of
// componentID, the way ScanService.Run does on success.
func publishInventory(t *testing.T, db *config.GateDB, componentID int64, pkgs []component.PackageRef) {
	t.Helper()
	ctx := context.Background()
	res, err := db.Exec(`INSERT INTO scan_runs (component_id, trigger, status, sbom_blob_path, sbom_size_bytes, sbom_sha256)
	                     VALUES (?, 'upload', 'done', 'sboms/x.json', 1, 'abc')`, componentID)
	require.NoError(t, err)
	runID, err := res.LastInsertId()
	require.NoError(t, err)
	store := component.NewStore(db)
	require.NoError(t, store.SetLastScanID(ctx, componentID, runID))
	applied, err := store.ReplaceComponentPackages(ctx, componentID, runID, pkgs)
	require.NoError(t, err)
	require.True(t, applied)
}
