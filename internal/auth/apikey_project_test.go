package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
)

func newProjectSvc(t *testing.T, cfg project.Config) (*config.GateDB, project.Service) {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	svc, err := project.NewService(cfg, db)
	require.NoError(t, err)
	t.Cleanup(svc.Stop)
	return db, svc
}

func TestMiddleware_ProjectFromUsername_LazyCreate(t *testing.T) {
	db, svc := newProjectSvc(t, project.Config{Mode: project.ModeLazy})

	// Create a PAT.
	plaintext := "sgw_test_pat"
	_, err := db.CreateAPIKey(sha256Hex(plaintext), "pat-name", "dev@example.com")
	require.NoError(t, err)

	mw := NewAPIKeyMiddleware(db, "").WithProjectService(svc)
	defer mw.Stop()

	var captured *project.Project
	h := mw.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = project.FromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", basicAuthHeader("team-alpha", plaintext))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, captured)
	assert.Equal(t, "team-alpha", captured.Label)
	assert.Equal(t, "lazy", captured.CreatedVia)
}

func TestMiddleware_EmptyUsername_MapsToDefaultProject(t *testing.T) {
	db, svc := newProjectSvc(t, project.Config{Mode: project.ModeLazy})
	plaintext := "sgw_test_pat"
	_, err := db.CreateAPIKey(sha256Hex(plaintext), "pat", "dev@example.com")
	require.NoError(t, err)

	mw := NewAPIKeyMiddleware(db, "").WithProjectService(svc)
	defer mw.Stop()

	var captured *project.Project
	h := mw.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = project.FromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", basicAuthHeader("", plaintext))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, captured)
	assert.Equal(t, "default", captured.Label)
}

func TestMiddleware_StrictMode_UnknownLabel_Returns403(t *testing.T) {
	db, svc := newProjectSvc(t, project.Config{Mode: project.ModeStrict})
	plaintext := "sgw_test_pat"
	_, err := db.CreateAPIKey(sha256Hex(plaintext), "pat", "dev@example.com")
	require.NoError(t, err)

	mw := NewAPIKeyMiddleware(db, "").WithProjectService(svc)
	defer mw.Stop()

	h := mw.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", basicAuthHeader("never-created", plaintext))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "project_not_found")
}

func TestMiddleware_InvalidLabel_Returns400(t *testing.T) {
	db, svc := newProjectSvc(t, project.Config{Mode: project.ModeLazy})
	plaintext := "sgw_test_pat"
	_, err := db.CreateAPIKey(sha256Hex(plaintext), "pat", "dev@example.com")
	require.NoError(t, err)

	mw := NewAPIKeyMiddleware(db, "").WithProjectService(svc)
	defer mw.Stop()

	h := mw.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", basicAuthHeader("bad@chars!!", plaintext))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid_project_label")
}

func TestMiddleware_UsernameIsNotKeyOwnerEmail(t *testing.T) {
	// Regression: ensure Basic auth username (NOT key.OwnerEmail) drives project label.
	db, svc := newProjectSvc(t, project.Config{Mode: project.ModeLazy})
	plaintext := "sgw_test_pat"
	_, err := db.CreateAPIKey(sha256Hex(plaintext), "pat", "owner@example.com")
	require.NoError(t, err)

	mw := NewAPIKeyMiddleware(db, "").WithProjectService(svc)
	defer mw.Stop()

	var captured *project.Project
	h := mw.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = project.FromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", basicAuthHeader("payments-service", plaintext))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, captured)
	// Critical: label comes from Basic auth username, not from owner email.
	assert.Equal(t, "payments-service", captured.Label)
	assert.NotEqual(t, "owner@example.com", captured.Label)
}

func TestMiddleware_ScopesSurviveProjectResolution(t *testing.T) {
	// Regression: WithScopes must be applied to the same ctx that is threaded
	// past project.WithContext, so the downstream RequireScope("proxy:fetch")
	// still sees the scope when project resolution is enabled.
	db, svc := newProjectSvc(t, project.Config{Mode: project.ModeLazy})
	plaintext := "sgw_fetch_proj"
	_, err := db.CreateAPIKeyWithScopes(sha256Hex(plaintext), "pat", "dev@example.com", "proxy:fetch")
	require.NoError(t, err)

	mw := NewAPIKeyMiddleware(db, "").WithProjectService(svc)
	defer mw.Stop()

	handler := mw.Authenticate(RequireScope("proxy:fetch")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NotNil(t, project.FromContext(r.Context()), "project must still be resolved")
		w.WriteHeader(http.StatusOK)
	})))

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", basicAuthHeader("team-alpha", plaintext))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestMiddleware_GlobalToken_ProjectResolution(t *testing.T) {
	db, svc := newProjectSvc(t, project.Config{Mode: project.ModeLazy})
	mw := NewAPIKeyMiddleware(db, "gt-secret").WithProjectService(svc)
	defer mw.Stop()

	var captured *project.Project
	h := mw.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = project.FromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", basicAuthHeader("ci-pipeline", "gt-secret"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, captured)
	assert.Equal(t, "ci-pipeline", captured.Label)
}

func TestMiddleware_DisabledProject_Returns403AndAudits(t *testing.T) {
	db, svc := newProjectSvc(t, project.Config{Mode: project.ModeLazy})
	plaintext := "sgw_test_pat"
	_, err := db.CreateAPIKey(sha256Hex(plaintext), "pat", "dev@example.com")
	require.NoError(t, err)
	p, err := svc.Create("team-off", "", "")
	require.NoError(t, err)
	require.NoError(t, svc.Disable(p.ID))
	var before int
	require.NoError(t, db.Get(&before, `SELECT COUNT(*) FROM projects`))

	mw := NewAPIKeyMiddleware(db, "").WithProjectService(svc)
	defer mw.Stop()

	called := false
	h := mw.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	// Three refusals in a row: every one is refused, one audit row (debounce).
	var rec *httptest.ResponseRecorder
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", "/simple/requests/", nil)
		req.Header.Set("Authorization", basicAuthHeader("team-off", plaintext))
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	}

	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "project_disabled")
	assert.False(t, called, "a disabled project's request must not reach the proxy")

	var rows []struct {
		ProjectID *int64 `db:"project_id"`
		UserEmail string `db:"user_email"`
	}
	require.NoError(t, db.Select(&rows,
		`SELECT project_id, user_email FROM audit_log WHERE event_type = 'PROJECT_DISABLED'`))
	require.Len(t, rows, 1)
	require.NotNil(t, rows[0].ProjectID)
	assert.Equal(t, p.ID, *rows[0].ProjectID)
	assert.Equal(t, "dev@example.com", rows[0].UserEmail)

	// No fallback: no other project was created for the request.
	var n int
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM projects`))
	assert.Equal(t, before, n)
}
