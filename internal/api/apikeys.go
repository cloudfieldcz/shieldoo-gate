package api

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/auth"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

const (
	apiKeyPrefix    = "sgw_"
	apiKeyRandBytes = 32 // 256 bits of entropy
	apiKeyNameMax   = 255
)

// apiKeyCreateRequest is the JSON body for POST /api/v1/api-keys.
type apiKeyCreateRequest struct {
	Name   string   `json:"name"`
	Scopes []string `json:"scopes,omitempty"`
}

// apiKeyUpdateRequest is the JSON body for PATCH /api/v1/api-keys/{id}.
// A nil Name or Scopes (omitted or null) leaves the stored value unchanged.
type apiKeyUpdateRequest struct {
	Name   *string   `json:"name"`
	Scopes *[]string `json:"scopes"`
	// ExpectedScopes is an optional precondition: the effective scopes the client
	// based its edit on. It is only ever compared, never stored or granted.
	ExpectedScopes *[]string `json:"expected_scopes"`
}

// apiKeyCreateResponse is the JSON response for POST /api/v1/api-keys and
// POST /api/v1/api-keys/{id}/regenerate.
// The Token field contains the plaintext key — shown only once.
type apiKeyCreateResponse struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	OwnerEmail string    `json:"owner_email"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
	Scopes     []string  `json:"scopes"`
	Token      string    `json:"token"`
}

// handleCreateAPIKey creates a new API key and returns the plaintext token once.
func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	var req apiKeyCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	name, err := normalizeAPIKeyName(req.Name)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	// Generate plaintext token.
	plaintext, err := generateAPIKey()
	if err != nil {
		log.Error().Err(err).Msg("api: failed to generate api key")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate key"})
		return
	}

	// Hash for storage.
	hash := sha256Hex(plaintext)

	// Get owner from OIDC context.
	ownerEmail := ""
	if user := auth.UserFromContext(r.Context()); user != nil {
		ownerEmail = user.Email
	}

	// Validate + canonicalize scopes. Empty list defaults to legacy proxy:fetch.
	scopes, err := canonicalizeScopes(req.Scopes)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	// Subset enforcement: a caller may not mint a key with scopes it does not itself
	// hold (prevents privilege escalation / persistence). The global super-token ("*")
	// satisfies any scope; OIDC operator sessions hold auth.operatorScopes (every
	// defined scope), so an interactive admin can mint a key of any scope.
	if missing := firstScopeNotHeld(auth.ScopesFromContext(r.Context()), scopes); missing != "" {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "cannot grant scope you do not hold: " + missing,
		})
		return
	}

	id, err := s.db.CreateAPIKeyWithScopes(hash, name, ownerEmail, strings.Join(scopes, ","))
	if err != nil {
		log.Error().Err(err).Msg("api: failed to create api key")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create key"})
		return
	}

	resp := apiKeyCreateResponse{
		ID:         id,
		Name:       name,
		OwnerEmail: ownerEmail,
		Enabled:    true,
		CreatedAt:  time.Now().UTC(),
		Scopes:     scopes,
		Token:      plaintext,
	}
	writeTokenResponse(w, http.StatusCreated, resp)
}

// writeTokenResponse writes a response that carries a plaintext token and keeps it out
// of HTTP caches.
func writeTokenResponse(w http.ResponseWriter, status int, resp apiKeyCreateResponse) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, resp)
}

// normalizeAPIKeyName trims the name and rejects a result that is empty, over-long or
// contains control characters (PostgreSQL cannot store NUL, and the others would
// garble lists and audit output).
func normalizeAPIKeyName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("name is required")
	}
	if len(name) > apiKeyNameMax {
		return "", fmt.Errorf("name too long (max %d bytes)", apiKeyNameMax)
	}
	if strings.ContainsFunc(name, unicode.IsControl) {
		return "", errors.New("name must not contain control characters")
	}
	return name, nil
}

// firstScopeNotHeld returns the first of scopes that held does not satisfy, or ""
// when all of them are satisfied.
func firstScopeNotHeld(held, scopes []string) string {
	for _, sc := range scopes {
		if !auth.ScopeSatisfiedBy(held, sc) {
			return sc
		}
	}
	return ""
}

// canonicalizeScopes validates the scopes requested for a new key. Empty input
// expands to [proxy:fetch] for backwards compatibility. This default applies to
// creation only; an edit must never turn an empty list into a grant.
func canonicalizeScopes(in []string) ([]string, error) {
	scopes, err := validateScopes(in)
	if err != nil {
		return nil, err
	}
	if len(scopes) == 0 {
		return []string{model.ScopeProxyFetch}, nil
	}
	return scopes, nil
}

// validateScopes rejects unknown scopes and returns the rest deduplicated in the
// canonical model.AllScopes order. Blank entries are skipped, so the result may be
// empty.
func validateScopes(in []string) ([]string, error) {
	seen := map[string]bool{}
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if !slices.Contains(model.AllScopes, s) {
			return nil, errInvalidScope(s)
		}
		seen[s] = true
	}
	out := make([]string, 0, len(seen))
	for _, allowed := range model.AllScopes {
		if seen[allowed] {
			out = append(out, allowed)
		}
	}
	return out, nil
}

// scopesNotIn returns the entries of a that are missing from b, in a's order.
func scopesNotIn(a, b []string) []string {
	out := []string{}
	for _, sc := range a {
		if !slices.Contains(b, sc) {
			out = append(out, sc)
		}
	}
	return out
}

func errInvalidScope(s string) error {
	return scopeError("invalid scope: " + s)
}

type scopeError string

func (e scopeError) Error() string { return string(e) }

// handleListAPIKeys returns API keys owned by the authenticated user.
func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if user == nil || user.Email == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}

	keys, err := s.db.ListAPIKeysByOwner(user.Email)
	if err != nil {
		log.Error().Err(err).Msg("api: failed to list api keys")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to list keys"})
		return
	}
	// KeyHash is excluded via json:"-" tag in model.APIKey.
	writeJSON(w, http.StatusOK, keys)
}

// handleUpdateAPIKey changes the name and/or scopes of an active key owned by the
// caller. The token itself is unaffected: both auth paths look the key up by hash on
// every request, so clients keep working and new scopes apply to their next request.
func (s *Server) handleUpdateAPIKey(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if user == nil || user.Email == "" {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid key id")
		return
	}

	// Unknown fields are rejected so a client sending e.g. "enabled" is not misled
	// into believing it took effect.
	var req apiKeyUpdateRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid request body: unexpected data after the JSON object")
		return
	}
	if req.Name == nil && req.Scopes == nil {
		writeError(w, http.StatusBadRequest, "nothing to update: provide name and/or scopes")
		return
	}
	var reqName string
	if req.Name != nil {
		if reqName, err = normalizeAPIKeyName(*req.Name); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	var reqScopes []string
	if req.Scopes != nil {
		if reqScopes, err = validateScopes(*req.Scopes); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if len(reqScopes) == 0 {
			writeError(w, http.StatusBadRequest, "at least one scope is required")
			return
		}
	}
	// A key always has at least one effective scope, so an empty expectation is a client
	// bug rather than a conflict.
	var expectedScopes []string
	if req.ExpectedScopes != nil {
		if expectedScopes, err = validateScopes(*req.ExpectedScopes); err != nil {
			writeError(w, http.StatusBadRequest, "expected_scopes: "+err.Error())
			return
		}
		if len(expectedScopes) == 0 {
			writeError(w, http.StatusBadRequest, "expected_scopes: at least one scope is required")
			return
		}
	}

	key, err := s.db.GetAPIKey(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "key not found")
		return
	}
	if err != nil {
		log.Error().Err(err).Int64("key_id", id).Msg("api: failed to load api key")
		writeError(w, http.StatusInternalServerError, "failed to update key")
		return
	}
	if key.OwnerEmail != user.Email {
		writeError(w, http.StatusForbidden, "you can only edit your own keys")
		return
	}
	if !key.Enabled {
		writeError(w, http.StatusConflict, "revoked keys cannot be edited")
		return
	}

	// Comparisons use effective scopes, so a legacy empty column counts as proxy:fetch.
	oldScopes := model.ScopeList(key.Scopes)

	// The UPDATE below only guards this handler's own read-to-write window. Clients send
	// expected_scopes to also detect a change made since they loaded the key; without it
	// a stale page would restore scopes removed elsewhere or drop ones added elsewhere.
	if req.ExpectedScopes != nil &&
		len(scopesNotIn(expectedScopes, oldScopes))+len(scopesNotIn(oldScopes, expectedScopes)) > 0 {
		writeError(w, http.StatusConflict, "the key's scopes were changed in the meantime; reload and try again")
		return
	}

	upd := config.APIKeyUpdate{
		ID: id, OwnerEmail: user.Email,
		OldName: key.Name, OldScopes: key.Scopes,
		NewName: key.Name, NewScopes: key.Scopes,
	}
	if req.Name != nil {
		upd.NewName = reqName
	}
	// The scopes column is only rewritten when the key's effective permissions change.
	newScopes := oldScopes
	added, removed := []string{}, []string{}
	if req.Scopes != nil {
		added = scopesNotIn(reqScopes, oldScopes)
		removed = scopesNotIn(oldScopes, reqScopes)
		if len(added)+len(removed) > 0 {
			newScopes = reqScopes
			upd.NewScopes = strings.Join(reqScopes, ",")
		}
	}

	// Subset enforcement applies to added scopes only: keeping a scope the key already
	// has grants nothing new, and dropping one is always allowed.
	if missing := firstScopeNotHeld(auth.ScopesFromContext(r.Context()), added); missing != "" {
		writeError(w, http.StatusForbidden, "cannot grant scope you do not hold: "+missing)
		return
	}

	if upd.NewName == upd.OldName && upd.NewScopes == upd.OldScopes {
		writeJSON(w, http.StatusOK, key)
		return
	}

	entry, err := apiKeyUpdateAuditEntry(r, user.Email, upd, oldScopes, newScopes, added, removed)
	if err != nil {
		log.Error().Err(err).Int64("key_id", id).Msg("api: failed to build api key audit entry")
		writeError(w, http.StatusInternalServerError, "failed to update key")
		return
	}
	err = s.db.UpdateAPIKeyWithAudit(r.Context(), upd, entry)
	if errors.Is(err, config.ErrAPIKeyNotEditable) {
		writeError(w, http.StatusConflict, "key was revoked or changed in the meantime; reload and try again")
		return
	}
	if err != nil {
		log.Error().Err(err).Int64("key_id", id).Msg("api: failed to update api key")
		writeError(w, http.StatusInternalServerError, "failed to update key")
		return
	}
	adapter.DispatchAlert(entry)

	key.Name = upd.NewName
	key.Scopes = upd.NewScopes
	writeJSON(w, http.StatusOK, key)
}

// apiKeyUpdateAuditEntry builds the audit row for an API key edit. A scope change is
// recorded as EventAPIKeyScopeChanged even when the name changed too, so alert filters
// can target privilege changes. The token and its hash are never included.
func apiKeyUpdateAuditEntry(r *http.Request, actor string, upd config.APIKeyUpdate, oldScopes, newScopes, added, removed []string) (model.AuditEntry, error) {
	metadata, err := json.Marshal(map[string]any{
		"api_key_id":  upd.ID,
		"owner_email": upd.OwnerEmail,
		"old_name":    upd.OldName,
		"new_name":    upd.NewName,
		"old_scopes":  oldScopes,
		"new_scopes":  newScopes,
		"added":       added,
		"removed":     removed,
	})
	if err != nil {
		return model.AuditEntry{}, fmt.Errorf("api: encoding api key audit metadata: %w", err)
	}

	eventType := model.EventAPIKeyRenamed
	var changes []string
	if upd.NewName != upd.OldName {
		changes = append(changes, fmt.Sprintf("renamed to %q", upd.NewName))
	}
	if len(added)+len(removed) > 0 {
		eventType = model.EventAPIKeyScopeChanged
		changes = append(changes, fmt.Sprintf("scopes %s -> %s",
			strings.Join(oldScopes, ","), strings.Join(newScopes, ",")))
	}

	return model.AuditEntry{
		Timestamp:    time.Now().UTC(),
		EventType:    eventType,
		ClientIP:     r.RemoteAddr,
		UserAgent:    r.UserAgent(),
		Reason:       fmt.Sprintf("api key %d %q: %s", upd.ID, upd.OldName, strings.Join(changes, "; ")),
		MetadataJSON: string(metadata),
		UserEmail:    actor,
		APIKeyID:     &upd.ID,
	}, nil
}

// handleRegenerateAPIKey replaces the secret of an active key owned by the caller and
// returns the new token once. Name, scopes and id stay; the old token stops working on
// its next request.
func (s *Server) handleRegenerateAPIKey(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if user == nil || user.Email == "" {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}

	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid key id")
		return
	}

	key, err := s.db.GetAPIKey(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "key not found")
		return
	}
	if err != nil {
		log.Error().Err(err).Int64("key_id", id).Msg("api: failed to load api key")
		writeError(w, http.StatusInternalServerError, "failed to regenerate key")
		return
	}
	if key.OwnerEmail != user.Email {
		writeError(w, http.StatusForbidden, "you can only regenerate your own keys")
		return
	}
	if !key.Enabled {
		writeError(w, http.StatusConflict, "revoked keys cannot be regenerated")
		return
	}

	// Unlike an edit, this hands out a working secret, so the caller must hold every
	// scope of the key, as when creating one.
	scopes := model.ScopeList(key.Scopes)
	if missing := firstScopeNotHeld(auth.ScopesFromContext(r.Context()), scopes); missing != "" {
		writeError(w, http.StatusForbidden, "cannot regenerate a key with a scope you do not hold: "+missing)
		return
	}

	plaintext, err := generateAPIKey()
	if err != nil {
		log.Error().Err(err).Int64("key_id", id).Msg("api: failed to generate api key")
		writeError(w, http.StatusInternalServerError, "failed to generate key")
		return
	}

	// The Bearer PAT middleware identifies a caller for rate limiting as "pat:<key hash>"
	// (internal/auth/pat_bearer.go). Comparing with it tells whether the key regenerates
	// itself; TestAPIKeysRegenerate_SelfByPAT guards this coupling.
	self := auth.ScopeKeyFromContext(r.Context()) == "pat:"+key.KeyHash

	entry, err := apiKeyRegenerateAuditEntry(r, user.Email, key, scopes, self)
	if err != nil {
		log.Error().Err(err).Int64("key_id", id).Msg("api: failed to build api key audit entry")
		writeError(w, http.StatusInternalServerError, "failed to regenerate key")
		return
	}
	err = s.db.RegenerateAPIKeyWithAudit(r.Context(), config.APIKeyRegeneration{
		ID: id, OwnerEmail: user.Email,
		OldKeyHash: key.KeyHash, OldScopes: key.Scopes,
		NewKeyHash: sha256Hex(plaintext),
	}, entry)
	if errors.Is(err, config.ErrAPIKeyNotEditable) {
		writeError(w, http.StatusConflict, "key was revoked, regenerated or changed in the meantime; reload and try again")
		return
	}
	if err != nil {
		log.Error().Err(err).Int64("key_id", id).Msg("api: failed to regenerate api key")
		// After a failed commit the outcome can be unknown, so do not promise either way.
		writeError(w, http.StatusInternalServerError,
			"failed to regenerate key; if the old token stopped working, regenerate again")
		return
	}
	adapter.DispatchAlert(entry)

	writeTokenResponse(w, http.StatusOK, apiKeyCreateResponse{
		ID:         key.ID,
		Name:       key.Name,
		OwnerEmail: key.OwnerEmail,
		Enabled:    true,
		CreatedAt:  key.CreatedAt,
		Scopes:     scopes,
		Token:      plaintext,
	})
}

// apiKeyRegenerateAuditEntry builds the audit row for a regenerated key. It never
// contains the old or new token, nor their hashes.
func apiKeyRegenerateAuditEntry(r *http.Request, actor string, key *model.APIKey, scopes []string, self bool) (model.AuditEntry, error) {
	metadata, err := json.Marshal(map[string]any{
		"api_key_id":  key.ID,
		"owner_email": key.OwnerEmail,
		"name":        key.Name,
		"scopes":      scopes,
		"self":        self,
	})
	if err != nil {
		return model.AuditEntry{}, fmt.Errorf("api: encoding api key audit metadata: %w", err)
	}
	return model.AuditEntry{
		Timestamp:    time.Now().UTC(),
		EventType:    model.EventAPIKeyRegenerated,
		ClientIP:     r.RemoteAddr,
		UserAgent:    r.UserAgent(),
		Reason:       fmt.Sprintf("api key %d %q: token regenerated", key.ID, key.Name),
		MetadataJSON: string(metadata),
		UserEmail:    actor,
		APIKeyID:     &key.ID,
	}, nil
}

// handleRevokeAPIKey permanently disables an API key.
// Only the key owner can revoke their own keys.
func (s *Server) handleRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if user == nil || user.Email == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}

	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid key id"})
		return
	}

	// Verify ownership before revoking.
	key, err := s.db.GetAPIKey(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "key not found"})
		return
	}
	if key.OwnerEmail != user.Email {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "you can only revoke your own keys"})
		return
	}

	if err := s.db.RevokeAPIKey(id); err != nil {
		log.Error().Err(err).Int64("key_id", id).Msg("api: failed to revoke api key")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to revoke key"})
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// generateAPIKey creates a new API key with the sgw_ prefix.
func generateAPIKey() (string, error) {
	b := make([]byte, apiKeyRandBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return apiKeyPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

