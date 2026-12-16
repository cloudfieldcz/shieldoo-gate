package config

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// ErrAPIKeyNotEditable is returned by UpdateAPIKeyWithAudit when the guarded
// UPDATE matches no row: the key was revoked, changed by someone else since it was
// read, or does not belong to the given owner.
var ErrAPIKeyNotEditable = errors.New("api key is revoked or was changed concurrently")

// APIKeyUpdate describes an edit of an API key's name and scopes. OldName and
// OldScopes must be the raw column values the caller read (they act as an
// optimistic lock); NewName and NewScopes are the raw values to store.
type APIKeyUpdate struct {
	ID         int64
	OwnerEmail string
	OldName    string
	OldScopes  string
	NewName    string
	NewScopes  string
}

// CreateAPIKey inserts a new API key record and returns the generated ID.
func (db *GateDB) CreateAPIKey(keyHash, name, ownerEmail string) (int64, error) {
	return db.CreateAPIKeyWithScopes(keyHash, name, ownerEmail, "proxy:fetch")
}

// CreateAPIKeyWithScopes inserts a new API key record with the supplied scopes
// (comma-separated; canonical scope tokens listed in internal/model/apikey.go).
func (db *GateDB) CreateAPIKeyWithScopes(keyHash, name, ownerEmail, scopes string) (int64, error) {
	var id int64
	err := db.QueryRow(
		"INSERT INTO api_keys (key_hash, name, owner_email, scopes) VALUES (?, ?, ?, ?) RETURNING id",
		keyHash, name, ownerEmail, scopes,
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("db: create api key: %w", err)
	}
	return id, nil
}

// GetAPIKeyByHash looks up an enabled API key by its SHA-256 hash.
// Returns nil if not found or disabled.
func (db *GateDB) GetAPIKeyByHash(keyHash string) (*model.APIKey, error) {
	var key model.APIKey
	err := db.Get(&key, "SELECT id, key_hash, name, owner_email, enabled, created_at, last_used_at, COALESCE(scopes, '') AS scopes FROM api_keys WHERE key_hash = ? AND enabled = TRUE", keyHash)
	if err != nil {
		return nil, err
	}
	return &key, nil
}

// ListAPIKeys returns all API keys: active keys first, then revoked ones, each
// group ordered by creation time descending.
func (db *GateDB) ListAPIKeys() ([]model.APIKey, error) {
	var keys []model.APIKey
	err := db.Select(&keys, "SELECT id, key_hash, name, owner_email, enabled, created_at, last_used_at, COALESCE(scopes, '') AS scopes FROM api_keys ORDER BY enabled DESC, created_at DESC, id DESC")
	if err != nil {
		return nil, fmt.Errorf("db: list api keys: %w", err)
	}
	return keys, nil
}

// ListAPIKeysByOwner returns API keys owned by the given email: active keys first,
// then revoked ones, each group ordered by creation time descending.
func (db *GateDB) ListAPIKeysByOwner(ownerEmail string) ([]model.APIKey, error) {
	var keys []model.APIKey
	err := db.Select(&keys, "SELECT id, key_hash, name, owner_email, enabled, created_at, last_used_at, COALESCE(scopes, '') AS scopes FROM api_keys WHERE owner_email = ? ORDER BY enabled DESC, created_at DESC, id DESC", ownerEmail)
	if err != nil {
		return nil, fmt.Errorf("db: list api keys by owner: %w", err)
	}
	return keys, nil
}

// GetAPIKey returns a single API key by ID (regardless of enabled state).
func (db *GateDB) GetAPIKey(id int64) (*model.APIKey, error) {
	var key model.APIKey
	err := db.Get(&key, "SELECT id, key_hash, name, owner_email, enabled, created_at, last_used_at, COALESCE(scopes, '') AS scopes FROM api_keys WHERE id = ?", id)
	if err != nil {
		return nil, fmt.Errorf("db: get api key: %w", err)
	}
	return &key, nil
}

// UpdateAPIKeyWithAudit changes the name and scopes of an active API key and writes
// the audit row in the same transaction, so a privilege change can never commit
// without its audit record. The secret (key_hash) is never touched.
//
// Returns ErrAPIKeyNotEditable (and writes nothing) when the key is revoked, is
// owned by someone else, or no longer holds OldName/OldScopes.
func (db *GateDB) UpdateAPIKeyWithAudit(ctx context.Context, u APIKeyUpdate, audit model.AuditEntry) error {
	if audit.Timestamp.IsZero() {
		audit.Timestamp = time.Now().UTC()
	}

	// Only tx.* may be used until commit: with an in-memory SQLite database a second
	// pooled connection would see a separate, empty database.
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("db: update api key: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	res, err := tx.ExecContext(ctx,
		`UPDATE api_keys SET name = ?, scopes = ?
		 WHERE id = ? AND owner_email = ? AND enabled = TRUE
		   AND name = ? AND COALESCE(scopes, '') = ?`,
		u.NewName, u.NewScopes, u.ID, u.OwnerEmail, u.OldName, u.OldScopes)
	if err != nil {
		return fmt.Errorf("db: update api key: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("db: update api key: %w", err)
	}
	if rows == 0 {
		return fmt.Errorf("db: update api key: %w", ErrAPIKeyNotEditable)
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO audit_log (ts, event_type, reason, metadata_json, user_email, client_ip, user_agent, api_key_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		audit.Timestamp, audit.EventType, audit.Reason, audit.MetadataJSON,
		audit.UserEmail, audit.ClientIP, audit.UserAgent, u.ID); err != nil {
		return fmt.Errorf("db: update api key: writing audit row: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("db: update api key: %w", err)
	}
	return nil
}

// RevokeAPIKey permanently disables an API key by setting enabled=false.
func (db *GateDB) RevokeAPIKey(id int64) error {
	res, err := db.Exec("UPDATE api_keys SET enabled = FALSE WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("db: revoke api key: %w", err)
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("db: revoke api key: key %d not found", id)
	}
	return nil
}

// TouchAPIKeyLastUsed updates the last_used_at timestamp for the given key.
func (db *GateDB) TouchAPIKeyLastUsed(id int64) error {
	_, err := db.Exec("UPDATE api_keys SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("db: touch api key last used: %w", err)
	}
	return nil
}
