package api_test

import (
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/api"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
)

// #417: no override-creating endpoint accepts a disabled project.

func disableProjectRow(t *testing.T, db *config.GateDB, id int64) {
	t.Helper()
	_, err := db.Exec(`UPDATE projects SET enabled = FALSE WHERE id = ?`, id)
	require.NoError(t, err)
}

func countOverrides(t *testing.T, db *config.GateDB, projectID int64) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM policy_overrides WHERE project_id = ?`, projectID).Scan(&n))
	return n
}

func TestCreateProjectOverride_DisabledProject_Returns409(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	pid := seedProject(t, svc, "off")
	require.NoError(t, svc.Disable(pid))

	resp := doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", pid), map[string]string{
		"ecosystem": "npm", "name": "left-pad", "scope": "package", "kind": "allow", "reason": "x",
	})
	assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "project is disabled")
	assert.Equal(t, 0, countOverrides(t, db, pid))
}

func TestHandleCreateOverride_DisabledProject_Returns409(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "off")
	disableProjectRow(t, db, pid)

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"project_id": pid, "ecosystem": "npm", "name": "axois", "scope": "package", "kind": "allow", "reason": "x",
	})
	assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
	assert.Equal(t, 0, countOverrides(t, db, pid))
}

func TestHandleCreateArtifactOverride_DisabledProject_Returns409(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "off")
	disableProjectRow(t, db, pid)
	insertTestArtifact(t, db, "pypi:requests:2.32.3", "pypi", "requests", "2.32.3")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:requests:2.32.3/override", map[string]any{
		"project_id": pid, "reason": "fp",
	})
	assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
	assert.Equal(t, 0, countOverrides(t, db, pid))
}

func TestHandleReleaseArtifact_DisabledProject_Returns409(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "off")
	disableProjectRow(t, db, pid)
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
	insertQuarantinedStatus(t, db, "pypi:evil:0.1.0", "soft quarantine: verdict MALICIOUS meets block threshold")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/release", map[string]any{"project_id": pid})
	assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
	assert.Equal(t, 0, countOverrides(t, db, pid))
}

// #422: an expired, never revoked override must not hold the unique active
// slot. Every create path revokes it (with an audit row) and inserts a new one.

func insertExpiredOverride(t *testing.T, db *config.GateDB, projectID int64, eco, name, version, scope, kind string) int64 {
	t.Helper()
	var id int64
	require.NoError(t, db.QueryRow(`INSERT INTO policy_overrides
		(ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, expires_at, revoked)
		VALUES (?, ?, ?, ?, ?, ?, 'old', 'test', ?, ?, FALSE) RETURNING id`,
		eco, name, version, scope, projectID, kind,
		time.Now().UTC().Add(-48*time.Hour), time.Now().UTC().Add(-time.Hour)).Scan(&id))
	return id
}

func assertExpiredRevokedAndAudited(t *testing.T, db *config.GateDB, expiredID, projectID int64) {
	t.Helper()
	var revoked bool
	require.NoError(t, db.QueryRow(`SELECT revoked FROM policy_overrides WHERE id = ?`, expiredID).Scan(&revoked))
	assert.True(t, revoked, "expired override must be revoked to free the active slot")
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM audit_log
		WHERE event_type = 'OVERRIDE_REVOKED' AND project_id = ? AND metadata_json LIKE ?`,
		projectID, fmt.Sprintf(`%%"override_id":%d,%%`, expiredID)).Scan(&n))
	assert.Equal(t, 1, n, "revoking the expired override must write an OVERRIDE_REVOKED audit row")
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM policy_overrides
		WHERE project_id = ? AND revoked = FALSE AND expires_at IS NULL`, projectID).Scan(&n))
	assert.Equal(t, 1, n, "exactly one new active override")
}

func assertProjectOverrideRecreatedAfterExpiry(t *testing.T, srv *api.Server, db *config.GateDB, pid int64) {
	t.Helper()
	expiredID := insertExpiredOverride(t, db, pid, "npm", "left-pad", "", "package", "allow")
	resp := doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", pid), map[string]string{
		"ecosystem": "npm", "name": "left-pad", "scope": "package", "kind": "allow", "reason": "renewed",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	assertExpiredRevokedAndAudited(t, db, expiredID, pid)
}

func TestCreateProjectOverride_ExpiredUnrevoked_RevokesAndCreates(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	assertProjectOverrideRecreatedAfterExpiry(t, srv, db, seedProject(t, svc, "acme"))
}

func TestCreateProjectOverride_ExpiredUnrevoked_Postgres_RevokesAndCreates(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := config.InitDB(config.DatabaseConfig{Backend: "postgres", Postgres: config.PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	srv := api.NewServer(db, nil, nil, nil)
	svc, err := project.NewService(project.Config{Mode: project.ModeStrict}, db)
	require.NoError(t, err)
	t.Cleanup(svc.Stop)
	srv.SetProjectService(svc)

	pid := seedProject(t, svc, fmt.Sprintf("exp-pg-%d", time.Now().UnixNano()))
	assertProjectOverrideRecreatedAfterExpiry(t, srv, db, pid)

	// The /overrides path (upsert) on PostgreSQL too.
	expiredID := insertExpiredOverride(t, db, pid, "nuget", "newtonsoft.json", "13.0.1", "version", "deny")
	resp := doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"project_id": pid, "ecosystem": "nuget", "name": "Newtonsoft.Json", "version": "13.0.1", "scope": "version", "kind": "deny", "reason": "renewed",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var revoked bool
	require.NoError(t, db.QueryRow(`SELECT revoked FROM policy_overrides WHERE id = ?`, expiredID).Scan(&revoked))
	assert.True(t, revoked)
	assert.Contains(t, resp.Body.String(), `"created":true`)

	// A repeat returns the existing row (created=false) on PostgreSQL too.
	resp = doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"project_id": pid, "ecosystem": "nuget", "name": "Newtonsoft.Json", "version": "13.0.1", "scope": "version", "kind": "deny", "reason": "again",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), `"created":false`)
	assert.Contains(t, resp.Body.String(), `"reason":"renewed"`)
}

func TestHandleCreateOverride_ExpiredUnrevoked_CreatesFreshRow(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	expiredID := insertExpiredOverride(t, db, pid, "npm", "lodash", "", "package", "deny")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"project_id": pid, "ecosystem": "npm", "name": "lodash", "scope": "package", "kind": "deny", "reason": "renewed",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	assertExpiredRevokedAndAudited(t, db, expiredID, pid)
}

func TestHandleReleaseArtifact_ExpiredUnrevokedAllow_CreatesFreshRow(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
	insertQuarantinedStatus(t, db, "pypi:evil:0.1.0", "soft quarantine: verdict MALICIOUS meets block threshold")
	expiredID := insertExpiredOverride(t, db, pid, "pypi", "evil", "0.1.0", "version", "allow")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/release", map[string]any{"project_id": pid})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assertExpiredRevokedAndAudited(t, db, expiredID, pid)
}

func TestCreateProjectOverride_ActiveUnexpired_StillReturns409(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	pid := seedProject(t, svc, "acme")
	_, err := db.Exec(`INSERT INTO policy_overrides
		(ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, expires_at, revoked)
		VALUES ('npm', 'left-pad', '', 'package', ?, 'allow', 'old', 'test', ?, ?, FALSE)`,
		pid, time.Now().UTC(), time.Now().UTC().Add(time.Hour))
	require.NoError(t, err)

	resp := doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", pid), map[string]string{
		"ecosystem": "npm", "name": "left-pad", "scope": "package", "kind": "allow", "reason": "dup",
	})
	assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
}
