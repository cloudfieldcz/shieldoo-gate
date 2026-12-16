package api_test

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/api"
)

// doChunked sends body with an unknown Content-Length, as a client using
// Transfer-Encoding: chunked does.
func doChunked(t *testing.T, srv *api.Server, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	return rec
}

func TestHandleReleaseArtifact_ChunkedBody_ProjectAndReasonHonoured(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
	insertQuarantinedStatus(t, db, "pypi:evil:0.1.0", "soft quarantine: verdict MALICIOUS meets block threshold")

	rec := doChunked(t, srv, "/api/v1/artifacts/pypi:evil:0.1.0/release",
		`{"project_id":`+strconv.FormatInt(pid, 10)+`,"reason":"chunked fp"}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var reason string
	require.NoError(t, db.QueryRow(`SELECT reason FROM policy_overrides WHERE project_id = ? AND name = 'evil'`, pid).Scan(&reason))
	assert.Equal(t, "chunked fp", reason)

	assert.Equal(t, http.StatusBadRequest, doChunked(t, srv, "/api/v1/artifacts/pypi:evil:0.1.0/release", `{"project_id":`).Code,
		"truncated JSON is a 400")
	assert.Equal(t, http.StatusBadRequest, doChunked(t, srv, "/api/v1/artifacts/pypi:evil:0.1.0/release", ``).Code,
		"an empty body has no project")
}

func TestHandleCreateArtifactOverride_ChunkedBody_ScopeAndProjectHonoured(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:requests:2.32.3", "pypi", "requests", "2.32.3")

	rec := doChunked(t, srv, "/api/v1/artifacts/pypi:requests:2.32.3/override",
		`{"project_id":`+strconv.FormatInt(pid, 10)+`,"scope":"package","reason":"chunked reason"}`)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var scope, version, reason string
	require.NoError(t, db.QueryRow(`SELECT scope, version, reason FROM policy_overrides WHERE project_id = ? AND name = 'requests'`, pid).
		Scan(&scope, &version, &reason))
	assert.Equal(t, "package", scope, "chunked scope must not fall back to the default 'version'")
	assert.Equal(t, "", version)
	assert.Equal(t, "chunked reason", reason, "chunked reason must not fall back to 'false positive'")

	assert.Equal(t, http.StatusBadRequest, doChunked(t, srv, "/api/v1/artifacts/pypi:requests:2.32.3/override", `{"scope":`).Code,
		"truncated JSON is a 400")
}
