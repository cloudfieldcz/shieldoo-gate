package api_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

const (
	mavenFileID = "maven:org.slf4j:slf4j-api:2.0.13:slf4j-api-2.0.13.jar"
	mavenGAVID  = "maven:org.slf4j:slf4j-api:2.0.13"
)

// scope=version on a per-file Maven artifact writes a hard manual quarantine
// on the GAV row (created when missing), which the Maven adapter enforces for
// every file of the version (#411).
func TestHandleQuarantineArtifact_MavenScopeVersion_QuarantinesGAVRow(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, mavenFileID, "maven", "org.slf4j:slf4j-api", "2.0.13")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/"+mavenFileID+"/quarantine", map[string]any{"scope": "version"})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), `"artifact_id":"`+mavenGAVID+`"`)

	var eco, name, version string
	require.NoError(t, db.QueryRow(`SELECT ecosystem, name, version FROM artifacts WHERE id = ?`, mavenGAVID).Scan(&eco, &name, &version))
	assert.Equal(t, []string{"maven", "org.slf4j:slf4j-api", "2.0.13"}, []string{eco, name, version})

	var status, reason string
	require.NoError(t, db.QueryRow(`SELECT status, quarantine_reason FROM artifact_status WHERE artifact_id = ?`, mavenGAVID).Scan(&status, &reason))
	assert.Equal(t, "QUARANTINED", status)
	assert.True(t, model.IsHardQuarantine(reason), reason)

	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM artifact_status WHERE artifact_id = ?`, mavenFileID).Scan(&n))
	assert.Equal(t, 0, n, "the file's own status is untouched")
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE event_type = 'QUARANTINED' AND artifact_id = ?`, mavenGAVID).Scan(&n))
	assert.Equal(t, 1, n)

	// Hard-quarantine rules apply to the GAV row: no second quarantine, no release.
	resp = doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/"+mavenFileID+"/quarantine", map[string]any{"scope": "version"})
	assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
	pid := insertProjectRow(t, db, "team-a")
	resp = doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/"+mavenGAVID+"/release", map[string]any{"project_id": pid})
	assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), "hard_quarantine")
}

func TestHandleQuarantineArtifact_MavenScopeVersion_ReusesLegacyGAVRow(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, mavenFileID, "maven", "org.slf4j:slf4j-api", "2.0.13")
	insertTestArtifact(t, db, mavenGAVID, "maven", "org.slf4j:slf4j-api", "2.0.13")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/"+mavenFileID+"/quarantine", map[string]any{"scope": "version"})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var sha string
	require.NoError(t, db.QueryRow(`SELECT sha256 FROM artifacts WHERE id = ?`, mavenGAVID).Scan(&sha))
	assert.Equal(t, "abc123", sha, "an existing GAV row keeps its data")
	assert.Equal(t, "QUARANTINED", artifactStatus(t, db, mavenGAVID))
}

func TestHandleQuarantineArtifact_ScopeVersionNotMavenFile_Returns400(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:requests:2.32.3", "pypi", "requests", "2.32.3")
	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:requests:2.32.3/quarantine", map[string]any{"scope": "version"})
	assert.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())

	resp = doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:requests:2.32.3/quarantine", map[string]any{"scope": "bogus"})
	assert.Equal(t, http.StatusBadRequest, resp.Code, resp.Body.String())
}

func TestHandleQuarantineArtifact_NoBody_QuarantinesTheFileOnly(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, mavenFileID, "maven", "org.slf4j:slf4j-api", "2.0.13")
	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/"+mavenFileID+"/quarantine", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, "QUARANTINED", artifactStatus(t, db, mavenFileID))
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM artifacts WHERE id = ?`, mavenGAVID).Scan(&n))
	assert.Equal(t, 0, n)
}

// A chunked request (unknown Content-Length) still carries its body: the
// scope must not silently fall back to "file".
func TestHandleQuarantineArtifact_ChunkedBody_ScopeVersionHonoured(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, mavenFileID, "maven", "org.slf4j:slf4j-api", "2.0.13")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/artifacts/"+mavenFileID+"/quarantine", strings.NewReader(`{"scope":"version"}`))
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = -1 // as for Transfer-Encoding: chunked
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"scope":"version"`)
	assert.Equal(t, "QUARANTINED", artifactStatus(t, db, mavenGAVID))
}

// An empty body (chunked or not) is the default scope "file"; malformed JSON
// is a 400.
func TestHandleQuarantineArtifact_EmptyOrMalformedBody(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, mavenFileID, "maven", "org.slf4j:slf4j-api", "2.0.13")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/artifacts/"+mavenFileID+"/quarantine", strings.NewReader(`{"scope":`))
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())

	req = httptest.NewRequest(http.MethodPost, "/api/v1/artifacts/"+mavenFileID+"/quarantine", strings.NewReader(""))
	req.ContentLength = -1
	rec = httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"scope":"file"`)
	assert.Equal(t, "QUARANTINED", artifactStatus(t, db, mavenFileID))
}
