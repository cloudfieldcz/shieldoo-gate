package api

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/auth"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

func setupTestServer(t *testing.T) (*Server, *config.GateDB) {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	s := &Server{db: db}
	return s, db
}

// withUser adds an authenticated user to the request context.
func withUser(r *http.Request, email, name string) *http.Request {
	user := &auth.UserInfo{Subject: "sub-" + email, Email: email, Name: name}
	ctx := auth.ContextWithUser(r.Context(), user)
	return r.WithContext(ctx)
}

// withScopes adds the caller's held scopes to the request context (as the auth
// middleware would). Required for the API-key minting subset check.
func withScopes(r *http.Request, scopes ...string) *http.Request {
	return r.WithContext(auth.WithScopes(r.Context(), scopes))
}

func TestCreateAPIKey_GeneratesValidKey(t *testing.T) {
	s, _ := setupTestServer(t)

	body := `{"name":"ci-pipeline"}`
	req := httptest.NewRequest("POST", "/api/v1/api-keys", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = withUser(req, "alice@example.com", "Alice")
	req = withScopes(req, "*") // operator-level caller
	rec := httptest.NewRecorder()

	s.handleCreateAPIKey(rec, req)

	assert.Equal(t, http.StatusCreated, rec.Code)

	var resp apiKeyCreateResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	assert.Equal(t, "ci-pipeline", resp.Name)
	assert.Equal(t, "alice@example.com", resp.OwnerEmail)
	assert.True(t, resp.Enabled)
	assert.True(t, strings.HasPrefix(resp.Token, "sgw_"), "token should have sgw_ prefix")
	assert.Greater(t, len(resp.Token), 40, "token should be at least 40 chars")
}

func TestCreateAPIKey_ReturnsPlaintextOnce(t *testing.T) {
	s, db := setupTestServer(t)

	body := `{"name":"one-time"}`
	req := httptest.NewRequest("POST", "/api/v1/api-keys", strings.NewReader(body))
	req = withUser(req, "alice@example.com", "Alice")
	req = withScopes(req, "*")
	rec := httptest.NewRecorder()
	s.handleCreateAPIKey(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code)

	var resp apiKeyCreateResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	assert.NotEmpty(t, resp.Token)

	// Verify hash is in DB, not plaintext.
	keys, err := db.ListAPIKeys()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	// The key_hash should be a hex SHA-256 (64 chars).
	assert.Len(t, keys[0].KeyHash, 64)
	assert.NotEqual(t, resp.Token, keys[0].KeyHash, "plaintext should not be stored as hash")
}

func TestListAPIKeys_FiltersByOwner(t *testing.T) {
	s, db := setupTestServer(t)

	_, err := db.CreateAPIKey("hash-alice", "alice-key", "alice@example.com")
	require.NoError(t, err)
	_, err = db.CreateAPIKey("hash-bob", "bob-key", "bob@example.com")
	require.NoError(t, err)

	// Alice should only see her own key.
	req := httptest.NewRequest("GET", "/api/v1/api-keys", nil)
	req = withUser(req, "alice@example.com", "Alice")
	rec := httptest.NewRecorder()
	s.handleListAPIKeys(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	var keys []model.APIKey
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&keys))
	require.Len(t, keys, 1)
	assert.Equal(t, "alice-key", keys[0].Name)
	assert.Empty(t, keys[0].KeyHash, "hash should never appear in API response")
}

func TestListAPIKeys_NoHashes(t *testing.T) {
	s, db := setupTestServer(t)

	_, err := db.CreateAPIKey("somehash", "key1", "user@example.com")
	require.NoError(t, err)

	req := httptest.NewRequest("GET", "/api/v1/api-keys", nil)
	req = withUser(req, "user@example.com", "User")
	rec := httptest.NewRecorder()
	s.handleListAPIKeys(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)

	var keys []model.APIKey
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&keys))
	require.Len(t, keys, 1)
	assert.Equal(t, "key1", keys[0].Name)
	// KeyHash should be empty due to json:"-" tag.
	assert.Empty(t, keys[0].KeyHash, "hash should never appear in API response")
}

func TestRevokeAPIKey_DisablesKey(t *testing.T) {
	s, db := setupTestServer(t)

	id, err := db.CreateAPIKey("revhash", "to-revoke", "alice@example.com")
	require.NoError(t, err)

	r := chi.NewRouter()
	r.Delete("/api/v1/api-keys/{id}", s.handleRevokeAPIKey)

	req := httptest.NewRequest("DELETE", "/api/v1/api-keys/"+itoa(id), nil)
	req = withUser(req, "alice@example.com", "Alice")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNoContent, rec.Code)

	// Verify key is disabled.
	_, err = db.GetAPIKeyByHash("revhash")
	assert.Error(t, err, "revoked key should not be found")
}

func TestRevokeAPIKey_RejectsNonOwner(t *testing.T) {
	s, db := setupTestServer(t)

	id, err := db.CreateAPIKey("hash-alice2", "alice-key", "alice@example.com")
	require.NoError(t, err)

	r := chi.NewRouter()
	r.Delete("/api/v1/api-keys/{id}", s.handleRevokeAPIKey)

	// Bob tries to revoke Alice's key.
	req := httptest.NewRequest("DELETE", "/api/v1/api-keys/"+itoa(id), nil)
	req = withUser(req, "bob@example.com", "Bob")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)

	// Verify key is still enabled.
	key, err := db.GetAPIKeyByHash("hash-alice2")
	require.NoError(t, err)
	assert.True(t, key.Enabled, "key should still be enabled after non-owner revoke attempt")
}

// A caller must not be able to mint a key with scopes it does not itself hold.
func TestCreateAPIKey_CannotGrantScopeNotHeld(t *testing.T) {
	s, _ := setupTestServer(t)

	body := `{"name":"escalate","scopes":["admin:write"]}`
	req := httptest.NewRequest("POST", "/api/v1/api-keys", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = withUser(req, "low@example.com", "Low")
	req = withScopes(req, model.ScopeProxyFetch, model.ScopeKeysManage) // no admin:write held
	rec := httptest.NewRecorder()

	s.handleCreateAPIKey(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code, "must not grant admin:write the caller lacks")
}

// A caller may mint a key with scopes it holds.
func TestCreateAPIKey_CanGrantHeldScope(t *testing.T) {
	s, _ := setupTestServer(t)

	body := `{"name":"ok","scopes":["proxy:fetch"]}`
	req := httptest.NewRequest("POST", "/api/v1/api-keys", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = withUser(req, "op@example.com", "Op")
	req = withScopes(req, model.ScopeProxyFetch, model.ScopeKeysManage)
	rec := httptest.NewRecorder()

	s.handleCreateAPIKey(rec, req)
	assert.Equal(t, http.StatusCreated, rec.Code)
}

func TestCreateAPIKey_MissingName_Returns400(t *testing.T) {
	s, _ := setupTestServer(t)

	body := `{"name":""}`
	req := httptest.NewRequest("POST", "/api/v1/api-keys", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleCreateAPIKey(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestCreateAPIKey_NameTooLong_Returns400(t *testing.T) {
	s, _ := setupTestServer(t)

	longName := strings.Repeat("a", 256)
	body := fmt.Sprintf(`{"name":"%s"}`, longName)
	req := httptest.NewRequest("POST", "/api/v1/api-keys", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleCreateAPIKey(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func itoa(i int64) string {
	return fmt.Sprintf("%d", i)
}

// patchAPIKey sends a PATCH through a chi router as the given user and scopes.
func patchAPIKey(s *Server, id, body, email string, scopes ...string) *httptest.ResponseRecorder {
	r := chi.NewRouter()
	r.Patch("/api/v1/api-keys/{id}", s.handleUpdateAPIKey)
	req := httptest.NewRequest("PATCH", "/api/v1/api-keys/"+id, strings.NewReader(body))
	req.Header.Set("User-Agent", "test-agent")
	if email != "" {
		req = withUser(req, email, "User")
	}
	req = withScopes(req, scopes...)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

// seedAPIKey stores a key owned by alice@example.com with raw scopes.
func seedAPIKey(t *testing.T, db *config.GateDB, hash, name, scopes string) int64 {
	t.Helper()
	id, err := db.CreateAPIKeyWithScopes(hash, name, "alice@example.com", scopes)
	require.NoError(t, err)
	return id
}

func apiKeyAuditRows(t *testing.T, db *config.GateDB) []model.AuditEntry {
	t.Helper()
	var rows []model.AuditEntry
	require.NoError(t, db.Select(&rows, `SELECT id, ts, event_type, COALESCE(client_ip, '') AS client_ip,
		COALESCE(user_agent, '') AS user_agent, COALESCE(reason, '') AS reason,
		COALESCE(metadata_json, '') AS metadata_json, COALESCE(user_email, '') AS user_email, api_key_id
		FROM audit_log ORDER BY id`))
	return rows
}

// assertAPIKeyUnchanged checks that a rejected edit left the row and audit log alone.
func assertAPIKeyUnchanged(t *testing.T, db *config.GateDB, id int64, name, scopes string) {
	t.Helper()
	key, err := db.GetAPIKey(id)
	require.NoError(t, err)
	assert.Equal(t, name, key.Name)
	assert.Equal(t, scopes, key.Scopes)
	assert.Empty(t, apiKeyAuditRows(t, db))
}

func TestUpdateAPIKey_RenameOnly_KeepsScopesAndHash(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "old", "proxy:fetch,keys:manage")

	rec := patchAPIKey(s, itoa(id), `{"name":"new"}`, "alice@example.com", "*")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	key, err := db.GetAPIKeyByHash("h")
	require.NoError(t, err)
	assert.Equal(t, "new", key.Name)
	assert.Equal(t, "proxy:fetch,keys:manage", key.Scopes)
}

func TestUpdateAPIKey_ChangeScopes_TokenStillAuthenticates(t *testing.T) {
	s, db := setupTestServer(t)
	const token = "sgw_test_token"
	id := seedAPIKey(t, db, sha256Hex(token), "ci", "proxy:fetch")

	// Input order and duplicates are canonicalized.
	rec := patchAPIKey(s, itoa(id), `{"scopes":["admin:read","scan:upload","admin:read"]}`, "alice@example.com", "*")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var held []string
	h := auth.NewPATBearerMiddleware(db, "", nil).Authenticate(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		held = auth.ScopesFromContext(r.Context())
	}))
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(httptest.NewRecorder(), req)
	assert.Equal(t, []string{"scan:upload", "admin:read"}, held)
}

func TestUpdateAPIKey_NameTrimmed_Returns200(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "old", "proxy:fetch")

	rec := patchAPIKey(s, itoa(id), `{"name":"  new  "}`, "alice@example.com", "*")
	require.Equal(t, http.StatusOK, rec.Code)
	key, err := db.GetAPIKey(id)
	require.NoError(t, err)
	assert.Equal(t, "new", key.Name)
}

func TestUpdateAPIKey_NoChange_Returns200WithoutAudit(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "proxy:fetch,scan:upload")

	rec := patchAPIKey(s, itoa(id), `{"name":"ci","scopes":["scan:upload","proxy:fetch"]}`, "alice@example.com", "*")
	assert.Equal(t, http.StatusOK, rec.Code)
	assertAPIKeyUnchanged(t, db, id, "ci", "proxy:fetch,scan:upload")
}

func TestUpdateAPIKey_Response_OmitsHashAndToken(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "secret-hash", "old", "proxy:fetch")

	rec := patchAPIKey(s, itoa(id), `{"name":"new","scopes":["proxy:fetch","scan:upload"]}`, "alice@example.com", "*")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotContains(t, rec.Body.String(), "secret-hash")

	var resp map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "new", resp["name"])
	assert.Equal(t, "proxy:fetch,scan:upload", resp["scopes"])
	assert.Equal(t, "alice@example.com", resp["owner_email"])
	assert.Equal(t, true, resp["enabled"])
	assert.NotContains(t, resp, "token")
	assert.NotContains(t, resp, "key_hash")
}

// assertUpdateRejected400 sends body as the owner and expects a 400 with no change.
func assertUpdateRejected400(t *testing.T, bodies ...string) {
	t.Helper()
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "scan:upload")
	for _, body := range bodies {
		rec := patchAPIKey(s, itoa(id), body, "alice@example.com", "*")
		assert.Equal(t, http.StatusBadRequest, rec.Code, "body %s", body)
	}
	assertAPIKeyUnchanged(t, db, id, "ci", "scan:upload")
}

func TestUpdateAPIKey_EmptyBody_Returns400(t *testing.T) {
	assertUpdateRejected400(t, ``, `{}`, `{"name":null,"scopes":null}`, `not json`)
}

func TestUpdateAPIKey_TrailingData_Returns400(t *testing.T) {
	assertUpdateRejected400(t, `{"name":"new"}{"name":"other"}`, `{"name":"new"} x`, `{"name":"new"}}`)
}

func TestUpdateAPIKey_ControlCharInName_Returns400(t *testing.T) {
	assertUpdateRejected400(t, `{"name":"a\u0000b"}`, `{"name":"a\nb"}`, `{"name":"a\u007fb"}`)
}

// expected_scopes is only a precondition, so it is not an update by itself.
func TestUpdateAPIKey_InvalidExpectedScopes_Returns400(t *testing.T) {
	assertUpdateRejected400(t,
		`{"expected_scopes":["scan:upload"]}`,
		`{"name":"new","expected_scopes":[]}`,
		`{"name":"new","expected_scopes":["nope"]}`)
}

func TestUpdateAPIKey_StaleExpectedScopes_Returns409(t *testing.T) {
	for name, tc := range map[string]struct{ current, body string }{
		// The client still shows admin:write, which was removed elsewhere.
		"removed elsewhere": {"proxy:fetch", `{"scopes":["proxy:fetch","scan:upload","admin:write"],"expected_scopes":["proxy:fetch","admin:write"]}`},
		// The client does not know about keys:manage, which was added elsewhere.
		"added elsewhere": {"proxy:fetch,keys:manage", `{"scopes":["proxy:fetch","scan:upload"],"expected_scopes":["proxy:fetch"]}`},
		// The requested state already holds, but the client's view was still stale.
		"would be a no-op": {"proxy:fetch", `{"scopes":["proxy:fetch"],"expected_scopes":["proxy:fetch","admin:write"]}`},
		"rename only":      {"proxy:fetch", `{"name":"new","expected_scopes":["admin:read"]}`},
	} {
		t.Run(name, func(t *testing.T) {
			s, db := setupTestServer(t)
			id := seedAPIKey(t, db, "h", "ci", tc.current)
			rec := patchAPIKey(s, itoa(id), tc.body, "alice@example.com", "*")
			assert.Equal(t, http.StatusConflict, rec.Code)
			assert.Contains(t, rec.Body.String(), "scopes were changed in the meantime")
			assertAPIKeyUnchanged(t, db, id, "ci", tc.current)
		})
	}
}

func TestUpdateAPIKey_MatchingExpectedScopes_Returns200(t *testing.T) {
	for _, current := range []string{"proxy:fetch,admin:read", "admin:read, proxy:fetch"} {
		s, db := setupTestServer(t)
		id := seedAPIKey(t, db, "h", "ci", current)
		rec := patchAPIKey(s, itoa(id), `{"scopes":["scan:upload"],"expected_scopes":["admin:read","proxy:fetch","admin:read"]}`, "alice@example.com", "*")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		key, err := db.GetAPIKey(id)
		require.NoError(t, err)
		assert.Equal(t, "scan:upload", key.Scopes)
	}
}

func TestUpdateAPIKey_ExpectedScopesLegacyEmpty_MatchesProxyFetch(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "")
	rec := patchAPIKey(s, itoa(id), `{"scopes":["proxy:fetch","scan:upload"],"expected_scopes":["proxy:fetch"]}`, "alice@example.com", "*")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// Without the precondition the last write wins, as before it existed.
func TestUpdateAPIKey_OmittedExpectedScopes_ReplacesScopes(t *testing.T) {
	for _, body := range []string{`{"scopes":["scan:upload"]}`, `{"scopes":["scan:upload"],"expected_scopes":null}`} {
		s, db := setupTestServer(t)
		id := seedAPIKey(t, db, "h", "ci", "proxy:fetch,admin:read")
		rec := patchAPIKey(s, itoa(id), body, "alice@example.com", "*")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		key, err := db.GetAPIKey(id)
		require.NoError(t, err)
		assert.Equal(t, "scan:upload", key.Scopes)
	}
}

// Claiming a scope in expected_scopes must not exempt it from the subset rule.
func TestUpdateAPIKey_ExpectedScopes_NeverGrant(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "proxy:fetch")
	rec := patchAPIKey(s, itoa(id), `{"scopes":["proxy:fetch","scan:upload"],"expected_scopes":["proxy:fetch","scan:upload"]}`,
		"alice@example.com", model.ScopeAdminWrite, model.ScopeKeysManage)
	assert.Equal(t, http.StatusConflict, rec.Code)
	rec = patchAPIKey(s, itoa(id), `{"scopes":["proxy:fetch","scan:upload"],"expected_scopes":["proxy:fetch"]}`,
		"alice@example.com", model.ScopeAdminWrite, model.ScopeKeysManage)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assertAPIKeyUnchanged(t, db, id, "ci", "proxy:fetch")
}

// An edit must never fall back to the create-time proxy:fetch default.
func TestUpdateAPIKey_EmptyScopes_Returns400(t *testing.T) {
	assertUpdateRejected400(t, `{"scopes":[]}`, `{"scopes":["", " "]}`, `{"name":"new","scopes":[]}`)
}

func TestUpdateAPIKey_InvalidScope_Returns400(t *testing.T) {
	assertUpdateRejected400(t, `{"scopes":["root"]}`, `{"scopes":["*"]}`)
}

func TestUpdateAPIKey_BlankName_Returns400(t *testing.T) {
	assertUpdateRejected400(t, `{"name":""}`, `{"name":"   "}`)
}

func TestUpdateAPIKey_NameTooLong_Returns400(t *testing.T) {
	assertUpdateRejected400(t, `{"name":"`+strings.Repeat("a", 256)+`"}`)
}

func TestUpdateAPIKey_UnknownField_Returns400(t *testing.T) {
	assertUpdateRejected400(t, `{"name":"new","enabled":true}`)
}

func TestUpdateAPIKey_InvalidID_Returns400(t *testing.T) {
	s, _ := setupTestServer(t)
	rec := patchAPIKey(s, "abc", `{"name":"new"}`, "alice@example.com", "*")
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestUpdateAPIKey_NoEmail_Returns401(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "proxy:fetch")
	rec := patchAPIKey(s, itoa(id), `{"name":"new"}`, "", "*")
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assertAPIKeyUnchanged(t, db, id, "ci", "proxy:fetch")
}

func TestUpdateAPIKey_NonOwner_Returns403(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "proxy:fetch")
	rec := patchAPIKey(s, itoa(id), `{"name":"new"}`, "bob@example.com", "*")
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assertAPIKeyUnchanged(t, db, id, "ci", "proxy:fetch")
}

func TestUpdateAPIKey_NotFound_Returns404(t *testing.T) {
	s, _ := setupTestServer(t)
	rec := patchAPIKey(s, "999", `{"name":"new"}`, "alice@example.com", "*")
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

// A database failure must not be reported as "not found".
func TestUpdateAPIKey_DatabaseError_Returns500(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "proxy:fetch")
	require.NoError(t, db.Close())
	rec := patchAPIKey(s, itoa(id), `{"name":"new"}`, "alice@example.com", "*")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
}

func TestUpdateAPIKey_RevokedKey_Returns409(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "proxy:fetch")
	require.NoError(t, db.RevokeAPIKey(id))
	rec := patchAPIKey(s, itoa(id), `{"name":"new"}`, "alice@example.com", "*")
	assert.Equal(t, http.StatusConflict, rec.Code)
	assertAPIKeyUnchanged(t, db, id, "ci", "proxy:fetch")
}

func TestUpdateAPIKey_AddScopeNotHeld_Returns403(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "proxy:fetch")
	rec := patchAPIKey(s, itoa(id), `{"scopes":["proxy:fetch","scan:upload"]}`, "alice@example.com",
		model.ScopeAdminWrite, model.ScopeKeysManage)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "cannot grant scope you do not hold: scan:upload")
	assertAPIKeyUnchanged(t, db, id, "ci", "proxy:fetch")
}

// Retaining a scope the caller lacks grants nothing new, so it is allowed.
func TestUpdateAPIKey_KeepScopeNotHeld_Returns200(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "proxy:fetch")
	rec := patchAPIKey(s, itoa(id), `{"scopes":["proxy:fetch","admin:read"]}`, "alice@example.com",
		model.ScopeAdminWrite, model.ScopeKeysManage)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	key, err := db.GetAPIKey(id)
	require.NoError(t, err)
	assert.Equal(t, "proxy:fetch,admin:read", key.Scopes)
}

func TestUpdateAPIKey_RemoveScopeNotHeld_Returns200(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "proxy:fetch,scan:upload")
	rec := patchAPIKey(s, itoa(id), `{"scopes":["proxy:fetch"]}`, "alice@example.com",
		model.ScopeAdminWrite, model.ScopeKeysManage)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	key, err := db.GetAPIKey(id)
	require.NoError(t, err)
	assert.Equal(t, "proxy:fetch", key.Scopes)
}

func TestUpdateAPIKey_KeysManage_CanBeAddedIfHeldAndRemoved(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "proxy:fetch")

	rec := patchAPIKey(s, itoa(id), `{"scopes":["proxy:fetch","keys:manage"]}`, "alice@example.com", model.ScopeAdminWrite)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	for _, tc := range []struct{ body, want string }{
		{`{"scopes":["proxy:fetch","keys:manage"]}`, "proxy:fetch,keys:manage"},
		{`{"scopes":["proxy:fetch"]}`, "proxy:fetch"},
	} {
		rec = patchAPIKey(s, itoa(id), tc.body, "alice@example.com", model.ScopeAdminWrite, model.ScopeKeysManage)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		key, err := db.GetAPIKey(id)
		require.NoError(t, err)
		assert.Equal(t, tc.want, key.Scopes)
	}
}

// Legacy keys have an empty scopes column meaning proxy:fetch. Resending that
// effective scope along with a rename is not a scope change.
func TestUpdateAPIKey_LegacyEmptyScopes_RenameLeavesColumnEmpty(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "old", "")
	rec := patchAPIKey(s, itoa(id), `{"name":"new","scopes":["proxy:fetch"]}`, "alice@example.com", model.ScopeKeysManage)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	key, err := db.GetAPIKey(id)
	require.NoError(t, err)
	assert.Equal(t, "new", key.Name)
	assert.Equal(t, "", key.Scopes)
	rows := apiKeyAuditRows(t, db)
	require.Len(t, rows, 1)
	assert.Equal(t, model.EventAPIKeyRenamed, rows[0].EventType)
}

func TestUpdateAPIKey_ScopeChange_WritesScopeChangedAudit(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "secret-hash", "ci", "proxy:fetch,admin:read")

	// Name and scopes change together: one row, classified as the scope change.
	rec := patchAPIKey(s, itoa(id), `{"name":"ci \"2\"","scopes":["proxy:fetch","scan:upload"]}`, "alice@example.com", "*")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rows := apiKeyAuditRows(t, db)
	require.Len(t, rows, 1)
	row := rows[0]
	assert.Equal(t, model.EventAPIKeyScopeChanged, row.EventType)
	assert.Equal(t, "alice@example.com", row.UserEmail)
	assert.Equal(t, "test-agent", row.UserAgent)
	assert.NotEmpty(t, row.ClientIP)
	require.NotNil(t, row.APIKeyID)
	assert.Equal(t, id, *row.APIKeyID)
	assert.Equal(t, fmt.Sprintf(`api key %d "ci": renamed to "ci \"2\""; scopes proxy:fetch,admin:read -> proxy:fetch,scan:upload`, id), row.Reason)
	assert.NotContains(t, row.Reason+row.MetadataJSON, "secret-hash")
	assert.JSONEq(t, fmt.Sprintf(`{"api_key_id":%d,"owner_email":"alice@example.com",
		"old_name":"ci","new_name":"ci \"2\"",
		"old_scopes":["proxy:fetch","admin:read"],"new_scopes":["proxy:fetch","scan:upload"],
		"added":["scan:upload"],"removed":["admin:read"]}`, id), row.MetadataJSON)
}

func TestUpdateAPIKey_RenameOnly_WritesRenamedAudit(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, "h", "ci", "proxy:fetch")
	rec := patchAPIKey(s, itoa(id), `{"name":"ci-main"}`, "alice@example.com", "*")
	require.Equal(t, http.StatusOK, rec.Code)

	rows := apiKeyAuditRows(t, db)
	require.Len(t, rows, 1)
	assert.Equal(t, model.EventAPIKeyRenamed, rows[0].EventType)
	assert.Equal(t, fmt.Sprintf(`api key %d "ci": renamed to "ci-main"`, id), rows[0].Reason)
	assert.JSONEq(t, fmt.Sprintf(`{"api_key_id":%d,"owner_email":"alice@example.com",
		"old_name":"ci","new_name":"ci-main","old_scopes":["proxy:fetch"],"new_scopes":["proxy:fetch"],
		"added":[],"removed":[]}`, id), rows[0].MetadataJSON)
}

func TestCreateAPIKey_WhitespaceName_Returns400(t *testing.T) {
	s, _ := setupTestServer(t)
	req := httptest.NewRequest("POST", "/api/v1/api-keys", strings.NewReader(`{"name":"   "}`))
	rec := httptest.NewRecorder()
	s.handleCreateAPIKey(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestCreateAPIKey_ControlCharInName_Returns400(t *testing.T) {
	s, db := setupTestServer(t)
	req := httptest.NewRequest("POST", "/api/v1/api-keys", strings.NewReader(`{"name":"a\u0000b"}`))
	req = withScopes(withUser(req, "alice@example.com", "Alice"), "*")
	rec := httptest.NewRecorder()
	s.handleCreateAPIKey(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	keys, err := db.ListAPIKeys()
	require.NoError(t, err)
	assert.Empty(t, keys)
}

func TestCreateAPIKey_NameTrimmed_StoresTrimmed(t *testing.T) {
	s, db := setupTestServer(t)
	req := httptest.NewRequest("POST", "/api/v1/api-keys", strings.NewReader(`{"name":"  ci  "}`))
	req = withScopes(withUser(req, "alice@example.com", "Alice"), "*")
	rec := httptest.NewRecorder()
	s.handleCreateAPIKey(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code)

	keys, err := db.ListAPIKeysByOwner("alice@example.com")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, "ci", keys[0].Name)
	assert.Equal(t, "proxy:fetch", keys[0].Scopes, "create keeps its proxy:fetch default")
}

func TestNormalizeAPIKeyName_Inputs_TrimmedOrRejected(t *testing.T) {
	name, err := normalizeAPIKeyName("\t ci \n")
	require.NoError(t, err)
	assert.Equal(t, "ci", name)

	name, err = normalizeAPIKeyName(" " + strings.Repeat("a", 255) + " ")
	require.NoError(t, err, "the limit applies after trimming")
	assert.Len(t, name, 255)

	for _, bad := range []string{"", "  ", strings.Repeat("a", 256), strings.Repeat("ž", 128), "a\x00b", "a\tb", "a\u0085b"} {
		_, err = normalizeAPIKeyName(bad)
		assert.Error(t, err, "%q", bad)
	}
}

func TestValidateScopes_Inputs_CanonicalizedOrRejected(t *testing.T) {
	got, err := validateScopes([]string{" keys:manage", "proxy:fetch", "", "proxy:fetch"})
	require.NoError(t, err)
	assert.Equal(t, []string{"proxy:fetch", "keys:manage"}, got)

	got, err = validateScopes([]string{"", " "})
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = validateScopes([]string{"proxy:fetch", "nope"})
	assert.EqualError(t, err, "invalid scope: nope")
}

func TestFirstScopeNotHeld_HeldAndMissing_ReturnsFirstMissing(t *testing.T) {
	held := []string{model.ScopeProxyFetch, model.ScopeAdminWrite}
	assert.Equal(t, "", firstScopeNotHeld(held, nil))
	assert.Equal(t, "", firstScopeNotHeld(held, []string{model.ScopeProxyFetch, model.ScopeAdminRead}))
	assert.Equal(t, "", firstScopeNotHeld([]string{"*"}, model.AllScopes))
	assert.Equal(t, model.ScopeScanUpload, firstScopeNotHeld(held, model.AllScopes))
}

func TestScopesNotIn_Lists_ReturnsDifferenceInOrder(t *testing.T) {
	assert.Equal(t, []string{"a", "c"}, scopesNotIn([]string{"a", "b", "c"}, []string{"b"}))
	assert.Equal(t, []string{}, scopesNotIn([]string{"a"}, []string{"a"}))
}

const testOldToken = "sgw_test_old_token"

// regenerateAPIKey sends POST .../regenerate through a chi router as the given user.
func regenerateAPIKey(s *Server, id, email string, scopes ...string) *httptest.ResponseRecorder {
	r := chi.NewRouter()
	r.Post("/api/v1/api-keys/{id}/regenerate", s.handleRegenerateAPIKey)
	req := httptest.NewRequest("POST", "/api/v1/api-keys/"+id+"/regenerate", nil)
	req.Header.Set("User-Agent", "test-agent")
	if email != "" {
		req = withUser(req, email, "User")
	}
	req = withScopes(req, scopes...)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

// decodeRegenerated expects a 200 and returns the response body.
func decodeRegenerated(t *testing.T, rec *httptest.ResponseRecorder) apiKeyCreateResponse {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code)
	var resp apiKeyCreateResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.True(t, strings.HasPrefix(resp.Token, "sgw_"))
	return resp
}

// assertNotRegenerated checks that a refused request returned no token, kept the old one
// working and wrote no audit row.
func assertNotRegenerated(t *testing.T, db *config.GateDB, rec *httptest.ResponseRecorder, wantStatus int) {
	t.Helper()
	assert.Equal(t, wantStatus, rec.Code)
	assert.NotContains(t, rec.Body.String(), "sgw_")
	_, err := db.GetAPIKeyByHash(sha256Hex(testOldToken))
	assert.NoError(t, err, "the old token must keep working")
	assert.Empty(t, apiKeyAuditRows(t, db))
}

func TestRegenerateAPIKey_ActiveKey_ReturnsNewTokenAndInvalidatesOld(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, sha256Hex(testOldToken), "ci", "proxy:fetch,keys:manage")
	_, err := db.Exec("UPDATE api_keys SET created_at = ? WHERE id = ?", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), id)
	require.NoError(t, err)

	rec := regenerateAPIKey(s, itoa(id), "alice@example.com", "*")
	resp := decodeRegenerated(t, rec)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.Equal(t, id, resp.ID)
	assert.Equal(t, "ci", resp.Name)
	assert.Equal(t, "alice@example.com", resp.OwnerEmail)
	assert.True(t, resp.Enabled)
	assert.Equal(t, []string{"proxy:fetch", "keys:manage"}, resp.Scopes)
	assert.True(t, resp.CreatedAt.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)), "created_at must come from the row")
	assert.NotContains(t, rec.Body.String(), sha256Hex(resp.Token))

	_, err = db.GetAPIKeyByHash(sha256Hex(testOldToken))
	assert.ErrorIs(t, err, sql.ErrNoRows)
	key, err := db.GetAPIKeyByHash(sha256Hex(resp.Token))
	require.NoError(t, err)
	assert.Equal(t, id, key.ID)
	assert.Equal(t, "proxy:fetch,keys:manage", key.Scopes)
	keys, err := db.ListAPIKeys()
	require.NoError(t, err)
	assert.Len(t, keys, 1, "no additional key may be created")
}

func TestRegenerateAPIKey_LegacyEmptyScopes_ReturnsProxyFetchAndLeavesColumnEmpty(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, sha256Hex(testOldToken), "ci", "")

	// The empty column still means proxy:fetch for the subset rule.
	rec := regenerateAPIKey(s, itoa(id), "alice@example.com", model.ScopeAdminWrite, model.ScopeKeysManage)
	assertNotRegenerated(t, db, rec, http.StatusForbidden)

	resp := decodeRegenerated(t, regenerateAPIKey(s, itoa(id), "alice@example.com", model.ScopeProxyFetch))
	assert.Equal(t, []string{"proxy:fetch"}, resp.Scopes)
	key, err := db.GetAPIKey(id)
	require.NoError(t, err)
	assert.Equal(t, "", key.Scopes)
}

func TestRegenerateAPIKey_KeyWithScopeNotHeld_Returns403AndKeepsOldToken(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, sha256Hex(testOldToken), "ci", "proxy:fetch,scan:upload")
	rec := regenerateAPIKey(s, itoa(id), "alice@example.com",
		model.ScopeProxyFetch, model.ScopeAdminWrite, model.ScopeKeysManage)
	assertNotRegenerated(t, db, rec, http.StatusForbidden)
	assert.Contains(t, rec.Body.String(), "cannot regenerate a key with a scope you do not hold: scan:upload")
}

func TestRegenerateAPIKey_CallerHoldsAllScopes_Returns200(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, sha256Hex(testOldToken), "ci", "proxy:fetch,admin:read")
	// admin:write implies admin:read.
	decodeRegenerated(t, regenerateAPIKey(s, itoa(id), "alice@example.com",
		model.ScopeProxyFetch, model.ScopeAdminWrite, model.ScopeKeysManage))
}

func TestRegenerateAPIKey_TwiceInARow_SecondTokenReplacesFirst(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, sha256Hex(testOldToken), "ci", "proxy:fetch")
	first := decodeRegenerated(t, regenerateAPIKey(s, itoa(id), "alice@example.com", "*"))
	second := decodeRegenerated(t, regenerateAPIKey(s, itoa(id), "alice@example.com", "*"))

	assert.False(t, first.Token == second.Token, "tokens must differ")
	_, err := db.GetAPIKeyByHash(sha256Hex(first.Token))
	assert.ErrorIs(t, err, sql.ErrNoRows)
	_, err = db.GetAPIKeyByHash(sha256Hex(second.Token))
	assert.NoError(t, err)
	assert.Len(t, apiKeyAuditRows(t, db), 2)
}

func TestRegenerateAPIKey_NoEmail_Returns401(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, sha256Hex(testOldToken), "ci", "proxy:fetch")
	assertNotRegenerated(t, db, regenerateAPIKey(s, itoa(id), "", "*"), http.StatusUnauthorized)
}

func TestRegenerateAPIKey_InvalidID_Returns400(t *testing.T) {
	s, _ := setupTestServer(t)
	assert.Equal(t, http.StatusBadRequest, regenerateAPIKey(s, "abc", "alice@example.com", "*").Code)
}

func TestRegenerateAPIKey_NonOwner_Returns403(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, sha256Hex(testOldToken), "ci", "proxy:fetch")
	assertNotRegenerated(t, db, regenerateAPIKey(s, itoa(id), "bob@example.com", "*"), http.StatusForbidden)
}

func TestRegenerateAPIKey_NotFound_Returns404(t *testing.T) {
	s, _ := setupTestServer(t)
	assert.Equal(t, http.StatusNotFound, regenerateAPIKey(s, "999", "alice@example.com", "*").Code)
}

func TestRegenerateAPIKey_RevokedKey_Returns409(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, sha256Hex(testOldToken), "ci", "proxy:fetch")
	require.NoError(t, db.RevokeAPIKey(id))
	rec := regenerateAPIKey(s, itoa(id), "alice@example.com", "*")
	assert.Equal(t, http.StatusConflict, rec.Code)
	key, err := db.GetAPIKey(id)
	require.NoError(t, err)
	assert.False(t, key.Enabled, "regeneration must never re-enable a key")
	assert.Equal(t, sha256Hex(testOldToken), key.KeyHash)
	assert.Empty(t, apiKeyAuditRows(t, db))
}

func TestRegenerateAPIKey_DatabaseError_Returns500(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, sha256Hex(testOldToken), "ci", "proxy:fetch")
	require.NoError(t, db.Close())
	assert.Equal(t, http.StatusInternalServerError, regenerateAPIKey(s, itoa(id), "alice@example.com", "*").Code)
}

// hexHash matches anything that looks like a SHA-256 in hex.
var hexHash = regexp.MustCompile(`[0-9a-fA-F]{64}`)

// The failure happens after the new token was generated, so this covers the error body
// and the log line.
func TestRegenerateAPIKey_AuditInsertFails_Returns500WithoutLeakingSecrets(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, sha256Hex(testOldToken), "ci", "proxy:fetch")
	_, err := db.Exec("ALTER TABLE audit_log RENAME TO audit_log_unavailable")
	require.NoError(t, err)

	var logs bytes.Buffer
	original := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = original })

	rec := regenerateAPIKey(s, itoa(id), "alice@example.com", "*")
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Contains(t, logs.String(), "failed to regenerate api key")
	for _, out := range []string{rec.Body.String(), logs.String()} {
		assert.NotContains(t, out, "sgw_")
		assert.NotRegexp(t, hexHash, out)
	}
	_, err = db.GetAPIKeyByHash(sha256Hex(testOldToken))
	assert.NoError(t, err, "the old token must keep working")
}

func TestRegenerateAPIKey_Audit_OmitsTokenAndHashes(t *testing.T) {
	s, db := setupTestServer(t)
	id := seedAPIKey(t, db, sha256Hex(testOldToken), "ci", "proxy:fetch,scan:upload")
	resp := decodeRegenerated(t, regenerateAPIKey(s, itoa(id), "alice@example.com", "*"))

	rows := apiKeyAuditRows(t, db)
	require.Len(t, rows, 1)
	row := rows[0]
	assert.Equal(t, model.EventAPIKeyRegenerated, row.EventType)
	assert.Equal(t, "alice@example.com", row.UserEmail)
	assert.Equal(t, "test-agent", row.UserAgent)
	assert.NotEmpty(t, row.ClientIP)
	require.NotNil(t, row.APIKeyID)
	assert.Equal(t, id, *row.APIKeyID)
	assert.Equal(t, fmt.Sprintf(`api key %d "ci": token regenerated`, id), row.Reason)
	assert.JSONEq(t, fmt.Sprintf(`{"api_key_id":%d,"owner_email":"alice@example.com","name":"ci",
		"scopes":["proxy:fetch","scan:upload"],"self":false}`, id), row.MetadataJSON)
	for _, secret := range []string{testOldToken, resp.Token, sha256Hex(testOldToken), sha256Hex(resp.Token)} {
		assert.False(t, strings.Contains(row.Reason+row.MetadataJSON, secret), "audit row contains a secret or its hash")
	}
}

func TestCreateAPIKey_Response_SetsNoStore(t *testing.T) {
	s, _ := setupTestServer(t)
	req := httptest.NewRequest("POST", "/api/v1/api-keys", strings.NewReader(`{"name":"ci"}`))
	req = withScopes(withUser(req, "alice@example.com", "Alice"), "*")
	rec := httptest.NewRecorder()
	s.handleCreateAPIKey(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
}
