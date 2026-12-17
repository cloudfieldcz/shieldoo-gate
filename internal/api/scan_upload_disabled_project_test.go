package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
)

// #417: an SBOM upload for a disabled project is refused before any
// component is resolved or created.
func TestHandleScanUpload_DisabledProject_Returns409(t *testing.T) {
	s, db := setupTestServer(t)
	s.vulnDeps = VulnDeps{Component: fakeComponentService{}} // panics if called
	svc, err := project.NewService(project.Config{Mode: project.ModeStrict}, db)
	require.NoError(t, err)
	t.Cleanup(svc.Stop)
	s.SetProjectService(svc)
	p, err := svc.Create("off", "", "")
	require.NoError(t, err)
	require.NoError(t, svc.Disable(p.ID))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/projects/off/components/app/scans", strings.NewReader("{}"))
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("label", "off")
	rctx.URLParams.Add("name", "app")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	rec := httptest.NewRecorder()
	s.handleScanUpload(rec, req)

	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "project is disabled")
}
