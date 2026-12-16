package config

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

func setupTestDB(t *testing.T) *GateDB {
	t.Helper()
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}

func TestCreateAPIKey_InsertsAndReturnsID(t *testing.T) {
	db := setupTestDB(t)

	id, err := db.CreateAPIKey("abc123hash", "test-key", "user@example.com")
	require.NoError(t, err)
	assert.Greater(t, id, int64(0))
}

func TestGetAPIKeyByHash_Found(t *testing.T) {
	db := setupTestDB(t)

	_, err := db.CreateAPIKey("hash1", "my-key", "owner@example.com")
	require.NoError(t, err)

	key, err := db.GetAPIKeyByHash("hash1")
	require.NoError(t, err)
	assert.Equal(t, "my-key", key.Name)
	assert.Equal(t, "owner@example.com", key.OwnerEmail)
	assert.True(t, key.Enabled)
}

func TestGetAPIKeyByHash_NotFound(t *testing.T) {
	db := setupTestDB(t)

	_, err := db.GetAPIKeyByHash("nonexistent")
	assert.Error(t, err)
}

func TestGetAPIKeyByHash_DisabledKeyNotReturned(t *testing.T) {
	db := setupTestDB(t)

	id, err := db.CreateAPIKey("hashX", "revoked-key", "user@example.com")
	require.NoError(t, err)
	require.NoError(t, db.RevokeAPIKey(id))

	_, err = db.GetAPIKeyByHash("hashX")
	assert.Error(t, err)
}

func TestListAPIKeys_ReturnsAll(t *testing.T) {
	db := setupTestDB(t)

	_, err := db.CreateAPIKey("h1", "key1", "a@example.com")
	require.NoError(t, err)
	_, err = db.CreateAPIKey("h2", "key2", "b@example.com")
	require.NoError(t, err)

	keys, err := db.ListAPIKeys()
	require.NoError(t, err)
	assert.Len(t, keys, 2)
}

func TestRevokeAPIKey_DisablesKey(t *testing.T) {
	db := setupTestDB(t)

	id, err := db.CreateAPIKey("hash_revoke", "to-revoke", "user@example.com")
	require.NoError(t, err)

	err = db.RevokeAPIKey(id)
	require.NoError(t, err)

	// Key should not be findable by hash (disabled).
	_, err = db.GetAPIKeyByHash("hash_revoke")
	assert.Error(t, err)
}

func TestRevokeAPIKey_NotFound(t *testing.T) {
	db := setupTestDB(t)

	err := db.RevokeAPIKey(99999)
	assert.Error(t, err)
}

func TestTouchAPIKeyLastUsed_UpdatesTimestamp(t *testing.T) {
	db := setupTestDB(t)

	id, err := db.CreateAPIKey("hash_touch", "touch-key", "user@example.com")
	require.NoError(t, err)

	// Initially last_used_at is nil.
	key, err := db.GetAPIKeyByHash("hash_touch")
	require.NoError(t, err)
	assert.Nil(t, key.LastUsedAt)

	// Touch and verify.
	require.NoError(t, db.TouchAPIKeyLastUsed(id))
	key, err = db.GetAPIKeyByHash("hash_touch")
	require.NoError(t, err)
	assert.NotNil(t, key.LastUsedAt)
}

// seedKeysWithRevoked creates four keys for one owner with explicit creation times
// and revokes the newest and the second oldest. Expected order: c, a, d, b.
func seedKeysWithRevoked(t *testing.T, db *GateDB) {
	t.Helper()
	for i, name := range []string{"a", "b", "c", "d"} {
		id, err := db.CreateAPIKey("hash-"+name, name, "user@example.com")
		require.NoError(t, err)
		_, err = db.Exec("UPDATE api_keys SET created_at = ? WHERE id = ?",
			time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC), id)
		require.NoError(t, err)
		if name == "b" || name == "d" {
			require.NoError(t, db.RevokeAPIKey(id))
		}
	}
}

func keyNames(keys []model.APIKey) []string {
	names := make([]string, 0, len(keys))
	for _, k := range keys {
		names = append(names, k.Name)
	}
	return names
}

func TestListAPIKeysByOwner_RevokedKeys_SortedAfterActive(t *testing.T) {
	db := setupTestDB(t)
	seedKeysWithRevoked(t, db)

	keys, err := db.ListAPIKeysByOwner("user@example.com")
	require.NoError(t, err)
	assert.Equal(t, []string{"c", "a", "d", "b"}, keyNames(keys))
}

func TestListAPIKeys_RevokedKeys_SortedAfterActive(t *testing.T) {
	db := setupTestDB(t)
	seedKeysWithRevoked(t, db)

	keys, err := db.ListAPIKeys()
	require.NoError(t, err)
	assert.Equal(t, []string{"c", "a", "d", "b"}, keyNames(keys))
}

func countAuditRows(t *testing.T, db *GateDB) int {
	t.Helper()
	var n int
	require.NoError(t, db.Get(&n, "SELECT COUNT(*) FROM audit_log"))
	return n
}

func TestUpdateAPIKeyWithAudit_ActiveKey_UpdatesRowAndWritesAudit(t *testing.T) {
	db := setupTestDB(t)
	id, err := db.CreateAPIKeyWithScopes("hash-edit", "old", "user@example.com", "proxy:fetch")
	require.NoError(t, err)
	before, err := db.GetAPIKey(id)
	require.NoError(t, err)

	err = db.UpdateAPIKeyWithAudit(context.Background(), APIKeyUpdate{
		ID: id, OwnerEmail: "user@example.com",
		OldName: "old", OldScopes: "proxy:fetch",
		NewName: "new", NewScopes: "proxy:fetch,scan:upload",
	}, model.AuditEntry{
		EventType: model.EventAPIKeyScopeChanged, Reason: "why", MetadataJSON: `{"x":1}`,
		UserEmail: "user@example.com", ClientIP: "192.0.2.1", UserAgent: "ua",
	})
	require.NoError(t, err)

	// The original hash still resolves, with the new name and scopes.
	after, err := db.GetAPIKeyByHash("hash-edit")
	require.NoError(t, err)
	assert.Equal(t, "new", after.Name)
	assert.Equal(t, "proxy:fetch,scan:upload", after.Scopes)
	assert.Equal(t, before.KeyHash, after.KeyHash)
	assert.Equal(t, before.CreatedAt, after.CreatedAt)
	assert.Equal(t, before.OwnerEmail, after.OwnerEmail)
	assert.True(t, after.Enabled)

	var row model.AuditEntry
	require.NoError(t, db.Get(&row, `SELECT ts, event_type, reason, metadata_json, user_email, client_ip, user_agent, api_key_id FROM audit_log`))
	assert.Equal(t, model.EventAPIKeyScopeChanged, row.EventType)
	assert.False(t, row.Timestamp.IsZero())
	assert.Equal(t, "why", row.Reason)
	assert.Equal(t, `{"x":1}`, row.MetadataJSON)
	assert.Equal(t, "user@example.com", row.UserEmail)
	assert.Equal(t, "192.0.2.1", row.ClientIP)
	assert.Equal(t, "ua", row.UserAgent)
	require.NotNil(t, row.APIKeyID)
	assert.Equal(t, id, *row.APIKeyID)
}

func TestUpdateAPIKeyWithAudit_RevokedKey_ReturnsNotEditableAndNoAudit(t *testing.T) {
	db := setupTestDB(t)
	id, err := db.CreateAPIKey("hash-rev", "old", "user@example.com")
	require.NoError(t, err)
	require.NoError(t, db.RevokeAPIKey(id))

	err = db.UpdateAPIKeyWithAudit(context.Background(), APIKeyUpdate{
		ID: id, OwnerEmail: "user@example.com",
		OldName: "old", OldScopes: "proxy:fetch", NewName: "new", NewScopes: "proxy:fetch",
	}, model.AuditEntry{EventType: model.EventAPIKeyRenamed})
	require.ErrorIs(t, err, ErrAPIKeyNotEditable)

	key, err := db.GetAPIKey(id)
	require.NoError(t, err)
	assert.Equal(t, "old", key.Name)
	assert.False(t, key.Enabled)
	assert.Zero(t, countAuditRows(t, db))
}

func TestUpdateAPIKeyWithAudit_StaleOldValues_ReturnsNotEditable(t *testing.T) {
	db := setupTestDB(t)
	id, err := db.CreateAPIKey("hash-stale", "current", "user@example.com")
	require.NoError(t, err)

	for _, u := range []APIKeyUpdate{
		{OldName: "stale", OldScopes: "proxy:fetch"},
		{OldName: "current", OldScopes: "admin:read"},
	} {
		u.ID, u.OwnerEmail, u.NewName, u.NewScopes = id, "user@example.com", "new", "scan:upload"
		err = db.UpdateAPIKeyWithAudit(context.Background(), u, model.AuditEntry{EventType: model.EventAPIKeyScopeChanged})
		require.ErrorIs(t, err, ErrAPIKeyNotEditable)
	}

	key, err := db.GetAPIKey(id)
	require.NoError(t, err)
	assert.Equal(t, "current", key.Name)
	assert.Equal(t, "proxy:fetch", key.Scopes)
	assert.Zero(t, countAuditRows(t, db))
}

func TestUpdateAPIKeyWithAudit_WrongOwner_ReturnsNotEditable(t *testing.T) {
	db := setupTestDB(t)
	id, err := db.CreateAPIKey("hash-owner", "old", "user@example.com")
	require.NoError(t, err)

	err = db.UpdateAPIKeyWithAudit(context.Background(), APIKeyUpdate{
		ID: id, OwnerEmail: "other@example.com",
		OldName: "old", OldScopes: "proxy:fetch", NewName: "new", NewScopes: "proxy:fetch",
	}, model.AuditEntry{EventType: model.EventAPIKeyRenamed})
	require.ErrorIs(t, err, ErrAPIKeyNotEditable)
	assert.Zero(t, countAuditRows(t, db))
}

// A privilege change must not survive when its audit row cannot be written.
func TestUpdateAPIKeyWithAudit_AuditInsertFails_RollsBackUpdate(t *testing.T) {
	db := setupTestDB(t)
	id, err := db.CreateAPIKey("hash-rollback", "old", "user@example.com")
	require.NoError(t, err)
	_, err = db.Exec("ALTER TABLE audit_log RENAME TO audit_log_unavailable")
	require.NoError(t, err)

	err = db.UpdateAPIKeyWithAudit(context.Background(), APIKeyUpdate{
		ID: id, OwnerEmail: "user@example.com",
		OldName: "old", OldScopes: "proxy:fetch", NewName: "new", NewScopes: "admin:write",
	}, model.AuditEntry{EventType: model.EventAPIKeyScopeChanged})
	require.ErrorContains(t, err, "writing audit row")

	key, err := db.GetAPIKey(id)
	require.NoError(t, err)
	assert.Equal(t, "old", key.Name)
	assert.Equal(t, "proxy:fetch", key.Scopes)
}

func TestRegenerateAPIKeyWithAudit_ActiveKey_ReplacesHashAndWritesAudit(t *testing.T) {
	db := setupTestDB(t)
	id, err := db.CreateAPIKeyWithScopes("hash-old", "ci", "user@example.com", "proxy:fetch,scan:upload")
	require.NoError(t, err)
	before, err := db.GetAPIKey(id)
	require.NoError(t, err)

	err = db.RegenerateAPIKeyWithAudit(context.Background(), APIKeyRegeneration{
		ID: id, OwnerEmail: "user@example.com",
		OldKeyHash: "hash-old", OldScopes: "proxy:fetch,scan:upload", NewKeyHash: "hash-new",
	}, model.AuditEntry{EventType: model.EventAPIKeyRegenerated, Reason: "why", UserEmail: "user@example.com"})
	require.NoError(t, err)

	_, err = db.GetAPIKeyByHash("hash-old")
	assert.ErrorIs(t, err, sql.ErrNoRows)
	after, err := db.GetAPIKeyByHash("hash-new")
	require.NoError(t, err)
	before.KeyHash = "hash-new"
	assert.Equal(t, before, after, "only the hash may change")

	var row model.AuditEntry
	require.NoError(t, db.Get(&row, `SELECT ts, event_type, reason, user_email, api_key_id FROM audit_log`))
	assert.Equal(t, model.EventAPIKeyRegenerated, row.EventType)
	assert.False(t, row.Timestamp.IsZero())
	assert.Equal(t, "why", row.Reason)
	require.NotNil(t, row.APIKeyID)
	assert.Equal(t, id, *row.APIKeyID)
}

// assertRegenerationRefused applies change to a valid regeneration of a fresh key and
// expects it to be refused without touching the key or the audit log.
func assertRegenerationRefused(t *testing.T, revoke bool, change func(*APIKeyRegeneration)) {
	t.Helper()
	db := setupTestDB(t)
	id, err := db.CreateAPIKey("hash-current", "ci", "user@example.com")
	require.NoError(t, err)
	if revoke {
		require.NoError(t, db.RevokeAPIKey(id))
	}
	r := APIKeyRegeneration{
		ID: id, OwnerEmail: "user@example.com",
		OldKeyHash: "hash-current", OldScopes: "proxy:fetch", NewKeyHash: "hash-new",
	}
	change(&r)

	err = db.RegenerateAPIKeyWithAudit(context.Background(), r, model.AuditEntry{EventType: model.EventAPIKeyRegenerated})
	require.ErrorIs(t, err, ErrAPIKeyNotEditable)

	key, err := db.GetAPIKey(id)
	require.NoError(t, err)
	assert.Equal(t, "hash-current", key.KeyHash)
	assert.Equal(t, !revoke, key.Enabled)
	assert.Zero(t, countAuditRows(t, db))
}

func TestRegenerateAPIKeyWithAudit_StaleKeyHash_ReturnsNotEditable(t *testing.T) {
	assertRegenerationRefused(t, false, func(r *APIKeyRegeneration) { r.OldKeyHash = "hash-stale" })
}

func TestRegenerateAPIKeyWithAudit_StaleScopes_ReturnsNotEditable(t *testing.T) {
	assertRegenerationRefused(t, false, func(r *APIKeyRegeneration) { r.OldScopes = "admin:read" })
}

func TestRegenerateAPIKeyWithAudit_RevokedKey_ReturnsNotEditableAndNoAudit(t *testing.T) {
	assertRegenerationRefused(t, true, func(*APIKeyRegeneration) {})
}

func TestRegenerateAPIKeyWithAudit_WrongOwner_ReturnsNotEditable(t *testing.T) {
	assertRegenerationRefused(t, false, func(r *APIKeyRegeneration) { r.OwnerEmail = "other@example.com" })
}

// A new secret must not become valid when its audit row cannot be written.
func TestRegenerateAPIKeyWithAudit_AuditInsertFails_RollsBackHash(t *testing.T) {
	db := setupTestDB(t)
	id, err := db.CreateAPIKey("hash-old", "ci", "user@example.com")
	require.NoError(t, err)
	_, err = db.Exec("ALTER TABLE audit_log RENAME TO audit_log_unavailable")
	require.NoError(t, err)

	err = db.RegenerateAPIKeyWithAudit(context.Background(), APIKeyRegeneration{
		ID: id, OwnerEmail: "user@example.com",
		OldKeyHash: "hash-old", OldScopes: "proxy:fetch", NewKeyHash: "hash-new",
	}, model.AuditEntry{EventType: model.EventAPIKeyRegenerated})
	require.ErrorContains(t, err, "writing audit row")

	_, err = db.GetAPIKeyByHash("hash-old")
	assert.NoError(t, err)
	_, err = db.GetAPIKeyByHash("hash-new")
	assert.ErrorIs(t, err, sql.ErrNoRows)
}
