package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/auth"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
)

func newBodyLimitServer(t *testing.T) *Server {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return NewServer(db, nil, nil, nil)
}

// paddedJSON returns a JSON body of exactly size bytes: an invalid policy mode
// followed by whitespace, so the handler answers 400 once it sees the body.
func paddedJSON(size int) string {
	head := `{"mode":"bogus"}`
	return head + strings.Repeat(" ", size-len(head))
}

func serveBody(t *testing.T, s *Server, method, path, body string, chunked bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if chunked {
		req.ContentLength = -1
	}
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)
	return rec
}

func TestAdminBodyLimit_OverCapWithContentLength_Returns413(t *testing.T) {
	s := newBodyLimitServer(t)
	rec := serveBody(t, s, http.MethodPut, "/api/v1/admin/policy-mode", paddedJSON(maxAdminBodyBytes+1), false)
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "request body too large")
}

func TestAdminBodyLimit_OverCapChunked_Returns413(t *testing.T) {
	s := newBodyLimitServer(t)
	rec := serveBody(t, s, http.MethodPut, "/api/v1/admin/policy-mode", paddedJSON(maxAdminBodyBytes+1), true)
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code, rec.Body.String())
}

func TestAdminBodyLimit_AtCap_ReachesHandler(t *testing.T) {
	s := newBodyLimitServer(t)
	for _, chunked := range []bool{false, true} {
		rec := serveBody(t, s, http.MethodPut, "/api/v1/admin/policy-mode", paddedJSON(maxAdminBodyBytes), chunked)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "chunked=%v: %s", chunked, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "bogus", "the handler must see the full body")
	}
}

// The SBOM upload has its own, larger cap (vuln_scan.max_sbom_bytes) and must not be
// cut by the admin JSON cap.
func TestAdminBodyLimit_ScanUpload_NotCapped(t *testing.T) {
	s := newBodyLimitServer(t)
	s.vulnDeps = VulnDeps{Component: fakeComponentService{}}
	svc, err := project.NewService(project.Config{Mode: project.ModeStrict}, s.db)
	require.NoError(t, err)
	t.Cleanup(svc.Stop)
	s.SetProjectService(svc)

	body := strings.Repeat("x", 2*maxAdminBodyBytes)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/missing/components/app/scans", strings.NewReader(body))
	req = req.WithContext(auth.WithScopes(req.Context(), []string{"scan:upload"}))
	rec := httptest.NewRecorder()
	s.Routes().ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
}
