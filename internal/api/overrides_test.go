package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/api"
)

func TestHandleCreateOverride_Success(t *testing.T) {
	srv, db := newTestServer(t)
	router := srv.Routes()
	pid := insertProjectRow(t, db, "team-a")

	body := fmt.Sprintf(`{"project_id":%d,"ecosystem":"pypi","name":"requests","version":"2.32.3","scope":"version","reason":"false positive"}`, pid)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/overrides", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusCreated, w.Code)

	var resp map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, "pypi", resp["ecosystem"])
	assert.Equal(t, "requests", resp["name"])
	assert.Equal(t, "version", resp["scope"])
}

func TestHandleCreateOverride_InvalidScope(t *testing.T) {
	srv, _ := newTestServer(t)
	router := srv.Routes()

	body := `{"ecosystem":"pypi","name":"requests","version":"2.32.3","scope":"invalid","reason":"test"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/overrides", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandleListOverrides_Paginated(t *testing.T) {
	srv, db := newTestServer(t)
	now := time.Now().UTC()

	// Insert 3 overrides
	for i := 0; i < 3; i++ {
		_, err := db.Exec(
			`INSERT INTO policy_overrides (ecosystem, name, version, scope, reason, created_by, created_at, revoked)
			 VALUES ('pypi', 'pkg', ?, 'version', 'test', 'test', ?, 0)`,
			i, now)
		require.NoError(t, err)
	}

	router := srv.Routes()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/overrides?page=1&per_page=2", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	var resp struct {
		Data    []any `json:"data"`
		Page    int   `json:"page"`
		PerPage int   `json:"per_page"`
		Total   int   `json:"total"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, 3, resp.Total)
	assert.Equal(t, 2, resp.PerPage)
}

func TestHandleRevokeOverride_Success(t *testing.T) {
	srv, db := newTestServer(t)
	now := time.Now().UTC()

	_, err := db.Exec(
		`INSERT INTO policy_overrides (ecosystem, name, version, scope, reason, created_by, created_at, revoked)
		 VALUES ('pypi', 'requests', '2.32.3', 'version', 'fp', 'test', ?, 0)`, now)
	require.NoError(t, err)

	router := srv.Routes()
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/overrides/1", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)

	// Verify revoked in DB
	var revoked int
	err = db.QueryRow(`SELECT revoked FROM policy_overrides WHERE id = 1`).Scan(&revoked)
	require.NoError(t, err)
	assert.Equal(t, 1, revoked)
}

func TestHandleRevokeOverride_AlreadyRevoked_Returns409(t *testing.T) {
	srv, db := newTestServer(t)
	now := time.Now().UTC()

	_, err := db.Exec(
		`INSERT INTO policy_overrides (ecosystem, name, version, scope, reason, created_by, created_at, revoked, revoked_at)
		 VALUES ('pypi', 'requests', '2.32.3', 'version', 'fp', 'test', ?, 1, ?)`, now, now)
	require.NoError(t, err)

	router := srv.Routes()
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/overrides/1", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusConflict, w.Code)
}

// Ensure Server is exported (compile-time check).
var _ = (*api.Server)(nil)

func TestHandleListOverrides_PerPageAboveMax_ClampedToDefault(t *testing.T) {
	srv, _ := newTestServer(t)
	router := srv.Routes()
	for _, pp := range []string{"201", "2147483648", "99999999999999999999"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/overrides?per_page="+pp, nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code, pp)

		var resp struct {
			Data    []any `json:"data"`
			PerPage int   `json:"per_page"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		assert.Equal(t, 50, resp.PerPage, pp)
		assert.NotNil(t, resp.Data, pp)
	}
}

func TestHandleCreateOverride_OversizedBody_Returns413(t *testing.T) {
	srv, db := newTestServer(t)
	router := srv.Routes()
	pid := insertProjectRow(t, db, "team-a")

	reason := strings.Repeat("x", 2<<20)
	body := fmt.Sprintf(`{"project_id":%d,"ecosystem":"pypi","name":"requests","version":"1","scope":"version","reason":%q}`, pid, reason)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/overrides", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
}

func TestHandleCreateArtifactOverride_OversizedBody_Returns413(t *testing.T) {
	srv, db := newTestServer(t)
	router := srv.Routes()
	pid := insertProjectRow(t, db, "team-a")

	reason := strings.Repeat("x", 2<<20)
	body := fmt.Sprintf(`{"project_id":%d,"reason":%q}`, pid, reason)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/artifacts/pypi:requests:1/override", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
}
