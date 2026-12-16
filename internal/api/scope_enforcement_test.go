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
)

// newScopeTestServer builds a Server whose admin API is gated by the PAT-Bearer
// auth chain (no OIDC) with scope enforcement active, so a token's scopes drive
// authorization — mirroring a secured deployment (auth/proxy_auth enabled).
func newScopeTestServer(t *testing.T) (http.Handler, func(scopes string) string) {
	t.Helper()
	handler, mintToken, _ := newScopeTestServerWith(t, func(*Server) {})
	return handler, mintToken
}

// newAPIKeysScopeTestServer additionally enables auth + proxy_auth, without which
// the /api-keys routes are not registered.
func newAPIKeysScopeTestServer(t *testing.T) (http.Handler, func(scopes string) string, *config.GateDB) {
	t.Helper()
	return newScopeTestServerWith(t, func(s *Server) { s.SetProxyAuth(true, true) })
}

func newScopeTestServerWith(t *testing.T, configure func(*Server)) (http.Handler, func(scopes string) string, *config.GateDB) {
	t.Helper()
	s, db := setupTestServer(t)
	pat := auth.NewPATBearerMiddleware(db, "", nil)
	s.SetAdminAuthChain(auth.NewAdminAuthChain(pat, nil), pat)
	s.SetAdminScopeEnforcement(true)
	configure(s)
	handler := s.Routes()

	// mintToken inserts a PAT with the given comma-separated scopes and returns
	// the plaintext bearer token.
	mintToken := func(scopes string) string {
		plaintext := "sgw_test_" + scopes
		hash := sha256Hex(plaintext)
		_, err := db.CreateAPIKeyWithScopes(hash, "tok-"+scopes, "op@example.com", scopes)
		require.NoError(t, err)
		return plaintext
	}
	return handler, mintToken, db
}

func doBearer(handler http.Handler, method, path, token string) int {
	return doBearerBody(handler, method, path, token, "")
}

func doBearerBody(handler http.Handler, method, path, token, body string) int {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Code
}

func TestAdminAPI_ProxyFetchToken_ForbiddenOnEverything(t *testing.T) {
	handler, mint := newScopeTestServer(t)
	tok := mint("proxy:fetch")
	// Regression test for the reported privilege-escalation vuln: a proxy:fetch
	// token must NOT reach any admin route, read or write.
	assert.Equal(t, http.StatusForbidden, doBearer(handler, "GET", "/api/v1/artifacts", tok),
		"proxy:fetch must be forbidden on admin GET")
	assert.Equal(t, http.StatusForbidden, doBearer(handler, "POST", "/api/v1/artifacts/x/quarantine", tok),
		"proxy:fetch must be forbidden on admin mutation")
}

func TestAdminAPI_ReadToken_AllowsGetForbidsMutation(t *testing.T) {
	handler, mint := newScopeTestServer(t)
	tok := mint("admin:read")
	assert.NotEqual(t, http.StatusForbidden, doBearer(handler, "GET", "/api/v1/artifacts", tok),
		"admin:read should pass the GET authorization gate")
	assert.Equal(t, http.StatusForbidden, doBearer(handler, "POST", "/api/v1/artifacts/x/quarantine", tok),
		"admin:read must be forbidden on a mutation")
}

func TestAdminAPI_WriteToken_AllowsMutationAndRead(t *testing.T) {
	handler, mint := newScopeTestServer(t)
	tok := mint("admin:write")
	assert.NotEqual(t, http.StatusForbidden, doBearer(handler, "GET", "/api/v1/artifacts", tok),
		"admin:write should imply admin:read on GET")
	assert.NotEqual(t, http.StatusForbidden, doBearer(handler, "POST", "/api/v1/artifacts/x/quarantine", tok),
		"admin:write should pass the mutation authorization gate")
}

// TestAdminAPI_NoAuthMode_NotScopeGated reproduces the dev/no-auth regression:
// main.go wires the admin auth chain unconditionally ("always-on"), so adminChain
// is non-nil even when neither auth nor proxy_auth is enabled. In that explicit
// no-auth dev mode the chain is opened via AllowUnauthenticated(true) and scope
// enforcement is left OFF, or an unauthenticated dev/CI request to the admin API
// gets a spurious 403 (which broke the no-auth e2e run).
func TestAdminAPI_NoAuthMode_NotScopeGated(t *testing.T) {
	s, db := setupTestServer(t)
	pat := auth.NewPATBearerMiddleware(db, "", nil)
	s.SetAdminAuthChain(auth.NewAdminAuthChain(pat, nil).AllowUnauthenticated(true), pat)
	// Scope enforcement intentionally left OFF (no auth / no proxy_auth).
	handler := s.Routes()

	req := httptest.NewRequest("GET", "/api/v1/artifacts", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.NotEqual(t, http.StatusForbidden, rec.Code,
		"no-auth mode must leave the admin API open (no scope gate)")
	assert.NotEqual(t, http.StatusUnauthorized, rec.Code,
		"no-auth mode must leave the admin API open (no 401)")
}

// TestAdminAPI_ProxyAuthOnly_FailsClosed is the regression test for the CRITICAL
// "open admin API" finding: when proxy_auth is enabled but OIDC is NOT (oidc==nil),
// an anonymous request must be REJECTED, not silently passed to the handler. The
// chain fails closed (no AllowUnauthenticated) and scope enforcement is ON; admins
// authenticate with the global token as `Authorization: Bearer` (scope "*").
func TestAdminAPI_ProxyAuthOnly_FailsClosed(t *testing.T) {
	s, db := setupTestServer(t)
	const global = "super-secret-global-token"
	pat := auth.NewPATBearerMiddleware(db, global, nil)
	// proxy-auth-only: OIDC nil, chain fails closed (no AllowUnauthenticated),
	// scope enforcement ON (mirrors main.go: !noAuthDevMode).
	s.SetAdminAuthChain(auth.NewAdminAuthChain(pat, nil), pat)
	s.SetAdminScopeEnforcement(true)
	handler := s.Routes()

	// Anonymous read — must be rejected (401 from the fail-closed chain).
	req := httptest.NewRequest("GET", "/api/v1/artifacts", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"proxy-auth-only mode must reject anonymous admin reads")

	// Anonymous mutation (the dangerous one: release/policy-mode) — must be rejected.
	mut := httptest.NewRequest("PUT", "/api/v1/admin/policy-mode", nil)
	mrec := httptest.NewRecorder()
	handler.ServeHTTP(mrec, mut)
	assert.Contains(t, []int{http.StatusUnauthorized, http.StatusForbidden}, mrec.Code,
		"proxy-auth-only mode must reject anonymous admin mutations")

	// Global token as Bearer still administers everything (scope "*").
	assert.NotEqual(t, http.StatusUnauthorized, doBearer(handler, "GET", "/api/v1/artifacts", global),
		"global token must authenticate the admin API")
	assert.NotEqual(t, http.StatusForbidden, doBearer(handler, "GET", "/api/v1/artifacts", global),
		"global token carries scope * and must pass the scope gate")
}

func TestHealth_NoCredentials_Unaffected(t *testing.T) {
	handler, _ := newScopeTestServer(t)
	req := httptest.NewRequest("GET", "/api/v1/health", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.NotEqual(t, http.StatusForbidden, rec.Code, "health must not require a scope")
	assert.NotEqual(t, http.StatusUnauthorized, rec.Code, "health must stay unauthenticated")
}

// patchOwnKeyWith mints a caller PAT with the given scopes plus a target key of the
// same owner, renames the target through the full router and returns the status and
// the target's resulting name.
func patchOwnKeyWith(t *testing.T, scopes string) (int, string) {
	t.Helper()
	handler, mint, db := newAPIKeysScopeTestServer(t)
	tok := mint(scopes)
	id, err := db.CreateAPIKey("target-hash", "target", "op@example.com")
	require.NoError(t, err)

	code := doBearerBody(handler, "PATCH", "/api/v1/api-keys/"+itoa(id), tok, `{"name":"renamed"}`)

	key, err := db.GetAPIKey(id)
	require.NoError(t, err)
	return code, key.Name
}

func TestAPIKeysPatch_AdminWriteWithoutKeysManage_Returns403(t *testing.T) {
	code, name := patchOwnKeyWith(t, "admin:write")
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, "target", name)
}

func TestAPIKeysPatch_KeysManageWithoutAdminWrite_Returns403(t *testing.T) {
	code, name := patchOwnKeyWith(t, "keys:manage")
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, "target", name)
}

func TestAPIKeysPatch_BothScopes_Returns200(t *testing.T) {
	code, name := patchOwnKeyWith(t, "admin:write,keys:manage")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "renamed", name)
}
