package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #417: no CVE ignore can be created on a component of a disabled project.
func TestHandleCreateIgnore_DisabledProject_Returns409(t *testing.T) {
	s, db := setupTestServer(t)
	s.vulnDeps = VulnDeps{Component: fakeComponentService{}} // Ignore is nil: must not be reached
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO projects (id, label, display_name, created_via, created_at, enabled)
		VALUES (77, 'off', 'off', 'seed', ?, FALSE)`, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO components (id, project_id, name, ecosystem, ai_enabled, enabled, created_at, created_via)
		VALUES (77, 77, 'app', 'pypi', 1, 1, ?, 'lazy')`, now)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/vulnerabilities/components/77/ignores",
		strings.NewReader(`{"cve_id":"CVE-2024-0001","package_name":"requests","reason":"x"}`))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "77")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	rec := httptest.NewRecorder()
	s.handleCreateIgnore(rec, req)

	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "project is disabled")
	var n int
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM cve_ignores`))
	assert.Equal(t, 0, n)
}
