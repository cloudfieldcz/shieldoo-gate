package api_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// ADR-023: every override-creating endpoint requires a project and never
// writes a global (project_id IS NULL) row or a shared CLEAN status.

func insertProjectRow(t *testing.T, db *config.GateDB, label string) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
		VALUES (?, '', '', ?, 'test', 1)`, label, time.Now().UTC())
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

func insertQuarantinedStatus(t *testing.T, db *config.GateDB, artifactID, reason string) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at)
		VALUES (?, 'QUARANTINED', ?, ?)`, artifactID, reason, time.Now().UTC())
	require.NoError(t, err)
}

func countGlobalOverrides(t *testing.T, db *config.GateDB) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM policy_overrides WHERE project_id IS NULL`).Scan(&n))
	return n
}

func artifactStatus(t *testing.T, db *config.GateDB, id string) string {
	t.Helper()
	var s string
	require.NoError(t, db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = ?`, id).Scan(&s))
	return s
}

func TestHandleCreateOverride_MissingProject_Returns400(t *testing.T) {
	srv, db := newTestServer(t)
	resp := doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"ecosystem": "pypi", "name": "requests", "version": "2.32.3", "scope": "version", "reason": "fp",
	})
	assert.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())
	assert.Equal(t, 0, countGlobalOverrides(t, db))
}

func TestHandleCreateOverride_UnknownProject_Returns404(t *testing.T) {
	srv, _ := newTestServer(t)
	resp := doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"project_id": 999, "ecosystem": "pypi", "name": "requests", "version": "2.32.3", "scope": "version", "reason": "fp",
	})
	assert.Equal(t, http.StatusNotFound, resp.Code, resp.Body.String())
}

func TestHandleCreateOverride_WithProject_CreatesProjectRowAndKeepsStatus(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:requests:2.32.3", "pypi", "requests", "2.32.3")
	insertQuarantinedStatus(t, db, "pypi:requests:2.32.3", "soft quarantine: verdict MALICIOUS meets block threshold")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"project_id": pid, "ecosystem": "pypi", "name": "requests", "version": "2.32.3", "scope": "version", "reason": "fp",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())

	var body map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	assert.EqualValues(t, pid, body["project_id"])
	assert.Equal(t, "allow", body["kind"])

	var projectID int64
	var kind string
	require.NoError(t, db.QueryRow(`SELECT project_id, kind FROM policy_overrides WHERE name = 'requests'`).Scan(&projectID, &kind))
	assert.Equal(t, pid, projectID)
	assert.Equal(t, "allow", kind)
	assert.Equal(t, 0, countGlobalOverrides(t, db))
	assert.Equal(t, "QUARANTINED", artifactStatus(t, db, "pypi:requests:2.32.3"), "a project override must not change the shared status")
}

func TestHandleCreateOverride_DenyKind_CreatesDenyRow(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	resp := doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
		"project_id": pid, "ecosystem": "npm", "name": "lodash", "scope": "package", "kind": "deny", "reason": "banned",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var kind string
	require.NoError(t, db.QueryRow(`SELECT kind FROM policy_overrides WHERE name = 'lodash'`).Scan(&kind))
	assert.Equal(t, "deny", kind)
}

func TestHandleListOverrides_FilterByProject_ReturnsProjectRows(t *testing.T) {
	srv, db := newTestServer(t)
	pa := insertProjectRow(t, db, "team-a")
	pb := insertProjectRow(t, db, "team-b")
	now := time.Now().UTC()
	for _, pid := range []int64{pa, pb} {
		_, err := db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
			VALUES ('npm', 'x', '', 'package', 'allow', ?, 'r', 'test', ?, FALSE)`, pid, now)
		require.NoError(t, err)
	}

	resp := doJSON(t, srv, http.MethodGet, "/api/v1/overrides?project_id="+strconv.FormatInt(pa, 10), nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var page struct {
		Data []struct {
			ProjectID *int64 `json:"project_id"`
			Kind      string `json:"kind"`
		} `json:"data"`
		Total int `json:"total"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &page))
	require.Equal(t, 1, page.Total)
	require.NotNil(t, page.Data[0].ProjectID)
	assert.Equal(t, pa, *page.Data[0].ProjectID)
	assert.Equal(t, "allow", page.Data[0].Kind)
}

func TestHandleCreateArtifactOverride_MissingProject_Returns400(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:requests:2.32.3", "pypi", "requests", "2.32.3")
	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:requests:2.32.3/override", map[string]any{"reason": "fp"})
	assert.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())
	assert.Equal(t, 0, countGlobalOverrides(t, db))
}

func TestHandleCreateArtifactOverride_WithProject_KeepsSharedStatus(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:requests:2.32.3", "pypi", "requests", "2.32.3")
	insertQuarantinedStatus(t, db, "pypi:requests:2.32.3", "soft quarantine: verdict MALICIOUS meets block threshold")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:requests:2.32.3/override", map[string]any{
		"project_id": pid, "reason": "fp", "scope": "version",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	assert.Equal(t, "QUARANTINED", artifactStatus(t, db, "pypi:requests:2.32.3"))
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM policy_overrides WHERE project_id = ? AND name = 'requests' AND version = '2.32.3' AND kind = 'allow'`, pid).Scan(&n))
	assert.Equal(t, 1, n)
	assert.Equal(t, 0, countGlobalOverrides(t, db))
}

func TestHandleReleaseArtifact_MissingProject_Returns400(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
	insertQuarantinedStatus(t, db, "pypi:evil:0.1.0", "soft quarantine: verdict MALICIOUS meets block threshold")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/release", nil)
	assert.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())
	assert.Equal(t, 0, countGlobalOverrides(t, db))
	assert.Equal(t, "QUARANTINED", artifactStatus(t, db, "pypi:evil:0.1.0"))
}

func TestHandleReleaseArtifact_SoftQuarantine_CreatesProjectOverrideKeepsStatus(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
	insertQuarantinedStatus(t, db, "pypi:evil:0.1.0", "soft quarantine: verdict MALICIOUS meets block threshold")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/release", map[string]any{"project_id": pid})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	var body map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	assert.EqualValues(t, pid, body["project_id"])
	assert.NotZero(t, body["override_id"])
	assert.Equal(t, "QUARANTINED", body["status"], "status is shared and stays unchanged")
	assert.Equal(t, "QUARANTINED", artifactStatus(t, db, "pypi:evil:0.1.0"))
	assert.Equal(t, 0, countGlobalOverrides(t, db))

	var auditProject int64
	require.NoError(t, db.QueryRow(`SELECT project_id FROM audit_log WHERE event_type = 'RELEASED' AND artifact_id = 'pypi:evil:0.1.0'`).Scan(&auditProject))
	assert.Equal(t, pid, auditProject)

	// Second release reuses the active row.
	resp = doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/release", map[string]any{"project_id": pid})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM policy_overrides WHERE project_id = ? AND revoked = FALSE`, pid).Scan(&n))
	assert.Equal(t, 1, n)
}

func TestHandleReleaseArtifact_HardQuarantine_Returns409(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")

	// Manual quarantine via the API marks the quarantine as hard.
	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/quarantine", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	resp = doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/release", map[string]any{"project_id": pid})
	require.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	assert.Equal(t, "hard_quarantine", body["error"])
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM policy_overrides`).Scan(&n))
	assert.Equal(t, 0, n)
}

func TestHandleQuarantineArtifact_OverwritesReasonWithManualMarker(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
	insertQuarantinedStatus(t, db, "pypi:evil:0.1.0", "soft quarantine: verdict MALICIOUS meets block threshold")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/quarantine", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	var reason string
	require.NoError(t, db.QueryRow(`SELECT quarantine_reason FROM artifact_status WHERE artifact_id = 'pypi:evil:0.1.0'`).Scan(&reason))
	assert.Equal(t, "manual quarantine via API", reason)
}

func TestHandleGetArtifact_ActiveOverrides_IncludeProjectAndKind(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
	_, err := db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('pypi', 'evil', '0.1.0', 'version', 'allow', ?, 'fp', 'test', ?, FALSE)`, pid, time.Now().UTC())
	require.NoError(t, err)

	resp := doJSON(t, srv, http.MethodGet, "/api/v1/artifacts/pypi:evil:0.1.0", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var body struct {
		ActiveOverrides []struct {
			ProjectID *int64 `json:"project_id"`
			Kind      string `json:"kind"`
		} `json:"active_overrides"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	require.Len(t, body.ActiveOverrides, 1)
	require.NotNil(t, body.ActiveOverrides[0].ProjectID)
	assert.Equal(t, pid, *body.ActiveOverrides[0].ProjectID)
	assert.Equal(t, "allow", body.ActiveOverrides[0].Kind)
}

func TestHandleRevokeOverride_ProjectOverride_AuditRowCarriesProjectID(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-audit")
	insertOverrideRow(t, db, pid, "requests", "2.32.3", "version", "fp", "alice@example.com", false)
	var oid int64
	require.NoError(t, db.QueryRow(`SELECT id FROM policy_overrides WHERE project_id = ?`, pid).Scan(&oid))

	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/v1/overrides/%d", oid), nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var auditProject sql.NullInt64
	require.NoError(t, db.QueryRow(`SELECT project_id FROM audit_log WHERE event_type = 'OVERRIDE_REVOKED'`).Scan(&auditProject))
	require.True(t, auditProject.Valid, "revoke audit row must carry the override's project_id")
	assert.Equal(t, pid, auditProject.Int64)
}

// Issue #412: the artifact ID of a scoped npm package carries the encoded name
// segment (_3_foo_bar); the override must name the real package (@foo/bar) or
// the policy engine, which matches on package names, never applies it.
func TestHandleCreateArtifactOverride_ScopedNPM_OverrideNamesPackage(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "npm:_3_foo_bar:1.0.0", "npm", "@foo/bar", "1.0.0")
	insertQuarantinedStatus(t, db, "npm:_3_foo_bar:1.0.0", "soft quarantine: verdict MALICIOUS meets block threshold")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/npm:_3_foo_bar:1.0.0/override", map[string]any{
		"project_id": pid, "reason": "fp", "scope": "version",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var name string
	require.NoError(t, db.QueryRow(`SELECT name FROM policy_overrides WHERE project_id = ?`, pid).Scan(&name))
	assert.Equal(t, "@foo/bar", name)
}

// The override created from a per-file Maven artifact covers the GAV: name
// "group:artifact" and the version come from the artifact row, not from
// splitting the ID (which yields name "group", version "artifact") (#411).
func TestHandleCreateArtifactOverride_MavenPerFileID_UsesArtifactRowNameVersion(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	id := "maven:org.slf4j:slf4j-api:2.0.13:slf4j-api-2.0.13-sources.jar"
	insertTestArtifact(t, db, id, "maven", "org.slf4j:slf4j-api", "2.0.13")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/"+id+"/override", map[string]any{
		"project_id": pid, "reason": "fp", "scope": "version",
	})
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var eco, name, version string
	require.NoError(t, db.QueryRow(`SELECT ecosystem, name, version FROM policy_overrides WHERE project_id = ?`, pid).Scan(&eco, &name, &version))
	assert.Equal(t, "maven", eco)
	assert.Equal(t, "org.slf4j:slf4j-api", name)
	assert.Equal(t, "2.0.13", version)
}
