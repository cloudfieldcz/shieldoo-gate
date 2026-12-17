package api_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Refs #415: overrides on a legacy Docker name never apply (artifact ids use
// the "_pull_"/"_push_" names); they must be refused, not stored dead.

func TestCreateOverride_LegacyDockerName_Returns400(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "docker-legacy-global")
	resp := doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"ecosystem": "docker", "name": "docker_io_library_nginx", "scope": "package", "kind": "deny", "reason": "x", "project_id": pid,
	})
	assert.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "_pull_")

	resp = doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"ecosystem": "docker", "name": "_pull_docker.io_slibrary_snginx", "scope": "package", "kind": "deny", "reason": "x", "project_id": pid,
	})
	assert.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
}

func TestCreateProjectOverride_LegacyDockerName_Returns400(t *testing.T) {
	srv, _, svc := newTestServerWithProjects(t)
	projectID := seedProject(t, svc, "docker-legacy")
	resp := doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", projectID), map[string]string{
		"ecosystem": "docker", "name": "docker_io_library_nginx", "scope": "package", "kind": "deny", "reason": "x",
	})
	assert.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())
}

func TestHandleCreateArtifactOverride_LegacyDockerRow_Returns409(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "docker-legacy-art")
	insertTestArtifact(t, db, "docker:docker_io_library_nginx:latest", "docker", "docker_io_library_nginx", "latest")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/artifacts/docker:docker_io_library_nginx:latest/override",
		bytes.NewBufferString(fmt.Sprintf(`{"project_id":%d,"reason":"fp"}`, pid)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM policy_overrides WHERE ecosystem = 'docker'`).Scan(&n))
	assert.Zero(t, n)
}

func TestHandleRelease_LegacyDockerRow_Returns409(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "docker-legacy-rel")
	insertTestArtifact(t, db, "docker:docker_io_library_nginx:latest", "docker", "docker_io_library_nginx", "latest")
	insertQuarantinedStatus(t, db, "docker:docker_io_library_nginx:latest", "soft quarantine: flagged")

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, releaseRequest(t, "/api/v1/artifacts/docker:docker_io_library_nginx:latest/release", pid))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM policy_overrides WHERE ecosystem = 'docker'`).Scan(&n))
	assert.Zero(t, n)
}
