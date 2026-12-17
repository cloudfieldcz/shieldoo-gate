package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/rs/zerolog/log"
)

// APIKeyMiddleware authenticates proxy requests using HTTP Basic Auth.
// The password field carries the API key (PAT or global token).
// The username field is interpreted as a project label (normalized, validated)
// and resolved to a Project record that is placed in the request context.
type APIKeyMiddleware struct {
	db          *config.GateDB
	globalToken string // plaintext global token from env; empty = disabled

	// projectSvc, when non-nil, resolves Basic auth username to a project
	// and injects it into the request context. If nil, project resolution is skipped.
	projectSvc project.Service

	// auditWriter, when non-nil, records super_token_used events whenever
	// the global token authenticates a proxy request.
	auditWriter *AuditWriter

	// disabledAudit debounces PROJECT_DISABLED rows per (project, identity).
	disabledAudit *disabledAuditDebouncer

	// lastUsed debounces last_used_at DB updates.
	// Key: api_keys.id, Value: time.Time of last flush.
	lastUsed      sync.Map
	flushInterval time.Duration
	stopFlush     chan struct{}
}

// NewAPIKeyMiddleware creates middleware that validates API keys via Basic Auth.
// globalToken is the plaintext global shared token (empty string disables it).
func NewAPIKeyMiddleware(db *config.GateDB, globalToken string) *APIKeyMiddleware {
	m := &APIKeyMiddleware{
		db:            db,
		globalToken:   globalToken,
		flushInterval: 30 * time.Second,
		stopFlush:     make(chan struct{}),
		disabledAudit: newDisabledAuditDebouncer(DisabledProjectAuditInterval),
	}
	go m.flushLoop()
	return m
}

// WithProjectService enables project resolution from the Basic auth username.
// Must be called before Authenticate is registered.
func (m *APIKeyMiddleware) WithProjectService(svc project.Service) *APIKeyMiddleware {
	m.projectSvc = svc
	return m
}

// WithAuditWriter wires an AuditWriter for super_token_used events on the proxy
// (Basic-auth) path. Must be called before Authenticate is registered.
func (m *APIKeyMiddleware) WithAuditWriter(w *AuditWriter) *APIKeyMiddleware {
	m.auditWriter = w
	return m
}

// Authenticate returns HTTP middleware that validates Basic Auth credentials.
func (m *APIKeyMiddleware) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || password == "" {
			writeProxyAuthError(w)
			return
		}

		var (
			identity string // rate-limit key for project.Resolve
			user     *UserInfo
			scopes   []string // capability scopes placed in context for RequireScope
		)

		// 1. Check global token (constant-time comparison).
		if m.globalToken != "" && subtle.ConstantTimeCompare([]byte(password), []byte(m.globalToken)) == 1 {
			user = &UserInfo{
				Email: username,
				Name:  "global-token",
			}
			identity = "global-token"
			scopes = []string{"*"} // super-token bypasses every RequireScope check
			// Security Invariant 6: global super-token use MUST be audited. Fail
			// CLOSED — if the audit row cannot be written, reject the request rather
			// than authenticate a privileged token with no trace.
			if m.auditWriter != nil {
				if err := m.auditWriter.WriteVulnEvent(r.Context(), model.AuditEntry{
					EventType:    model.EventSuperTokenUsed,
					Reason:       "proxy endpoint accessed via global token",
					ClientIP:     r.RemoteAddr,
					UserAgent:    r.UserAgent(),
					MetadataJSON: `{"name":"global-token","path":"basic-auth"}`,
				}); err != nil {
					log.Error().Err(err).Msg("auth: failed to audit super_token_used (failing closed)")
					writeProxyError(w, http.StatusInternalServerError, "audit_error",
						"Failed to record privileged token use")
					return
				}
			}
		} else {
			// 2. Check PAT via SHA-256 hash lookup.
			hash := sha256Hex(password)
			key, err := m.db.GetAPIKeyByHash(hash)
			if err != nil {
				if !errors.Is(err, sql.ErrNoRows) {
					log.Error().Err(err).Msg("auth: api key lookup failed")
				}
				writeProxyAuthError(w)
				return
			}
			// Debounce last_used_at update.
			m.touchLastUsed(key.ID)
			user = &UserInfo{
				Email: key.OwnerEmail,
				Name:  key.Name,
			}
			identity = hash
			scopes = ScopesFromAPIKey(key)
		}

		// Scopes are applied to the same ctx that is threaded past project
		// resolution below, so downstream RequireScope("proxy:fetch") sees them.
		ctx := WithScopes(ContextWithUser(r.Context(), user), scopes)

		// 3. Resolve project from Basic auth username (if project service is wired).
		if m.projectSvc != nil {
			proj, err := m.projectSvc.Resolve(ctx, username, identity)
			if err != nil {
				switch {
				case errors.Is(err, project.ErrInvalidLabel):
					writeProxyError(w, http.StatusBadRequest, "invalid_project_label",
						"Basic auth username is not a valid project label")
				case errors.Is(err, project.ErrProjectDisabled):
					m.auditDisabledProject(r, user, identity, err)
					writeProxyError(w, http.StatusForbidden, "project_disabled",
						"Project is disabled")
				case errors.Is(err, project.ErrProjectNotFound):
					writeProxyError(w, http.StatusForbidden, "project_not_found",
						"Unknown project label (projects.mode=strict)")
				case errors.Is(err, project.ErrCapReached):
					writeProxyError(w, http.StatusTooManyRequests, "project_cap_reached",
						"Maximum number of projects reached")
				case errors.Is(err, project.ErrRateLimited):
					writeProxyError(w, http.StatusTooManyRequests, "project_rate_limited",
						"Too many new projects created — slow down")
				default:
					log.Error().Err(err).Str("label", username).Msg("auth: project resolve failed")
					writeProxyError(w, http.StatusInternalServerError, "project_resolve_error",
						"Internal error during project resolution")
				}
				return
			}
			ctx = project.WithContext(ctx, proj)
		}

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// auditDisabledProject writes a PROJECT_DISABLED audit row for a proxy
// request refused because its label names a disabled project (#417), at most
// once per (project, identity) and DisabledProjectAuditInterval. The request
// is refused whether or not the row is written.
func (m *APIKeyMiddleware) auditDisabledProject(r *http.Request, user *UserInfo, identity string, err error) {
	var de *project.DisabledError
	if !errors.As(err, &de) || de.Project == nil {
		return
	}
	key := disabledAuditKey{projectID: de.Project.ID, identity: identity}
	if !m.disabledAudit.allow(key) {
		return
	}
	aw := m.auditWriter
	if aw == nil {
		aw = NewAuditWriter(m.db)
	}
	projectID := de.Project.ID
	email := ""
	if user != nil {
		email = user.Email
	}
	if werr := aw.WriteVulnEvent(r.Context(), model.AuditEntry{
		EventType: model.EventProjectDisabled,
		ProjectID: &projectID,
		Reason:    fmt.Sprintf("proxy request refused: project %q is disabled", de.Project.Label),
		ClientIP:  r.RemoteAddr,
		UserAgent: r.UserAgent(),
		UserEmail: email,
	}); werr != nil {
		m.disabledAudit.forget(key)
		log.Error().Err(werr).Int64("project_id", projectID).Msg("auth: failed to audit disabled project refusal")
	}
}

// Stop performs a final flush of last_used_at timestamps and stops the background goroutine.
func (m *APIKeyMiddleware) Stop() {
	close(m.stopFlush)
	m.flush()
}

// touchLastUsed records that a key was used. Actual DB write is debounced.
func (m *APIKeyMiddleware) touchLastUsed(keyID int64) {
	m.lastUsed.Store(keyID, time.Now())
}

// flushLoop periodically writes accumulated last_used_at timestamps to the DB.
func (m *APIKeyMiddleware) flushLoop() {
	ticker := time.NewTicker(m.flushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			m.flush()
		case <-m.stopFlush:
			return
		}
	}
}

// flush writes all pending last_used_at updates to the database.
func (m *APIKeyMiddleware) flush() {
	m.lastUsed.Range(func(key, value any) bool {
		keyID := key.(int64)
		m.lastUsed.Delete(keyID)
		if err := m.db.TouchAPIKeyLastUsed(keyID); err != nil {
			log.Warn().Err(err).Int64("key_id", keyID).Msg("auth: failed to update api key last_used_at")
		}
		return true
	})
}

// sha256Hex returns the lowercase hex-encoded SHA-256 hash of s.
func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// writeProxyAuthError writes a 401 response with WWW-Authenticate header for proxy endpoints.
func writeProxyAuthError(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="shieldoo-gate"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
}

// writeProxyError writes a non-auth error response (400/403/429/500) as JSON.
// Message is safe for client display — never include secrets or internal paths.
func writeProxyError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// Minimal, hand-rolled JSON — avoids the encoding/json dep here and matches the
	// terse style of the rest of the file. Message is trusted (not user-supplied).
	payload := `{"error":"` + code + `","message":"` + message + `"}`
	_, _ = w.Write([]byte(payload))
}
