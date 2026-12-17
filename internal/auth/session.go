package auth

import (
	"database/sql"
	"errors"
	"sync"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/rs/zerolog/log"
)

const (
	// sessionIDBytes is the entropy of an opaque session ID (256 bits).
	sessionIDBytes = 32
	// sessionJanitorInterval is how often expired sessions are swept from the DB.
	sessionJanitorInterval = 10 * time.Minute
	// defaultSessionTTL is the idle timeout when none is configured.
	defaultSessionTTL = 15 * time.Minute
	// defaultSessionMaxLifetime is the absolute session lifetime when none is configured.
	defaultSessionMaxLifetime = 12 * time.Hour
)

// SessionStore manages server-side admin UI sessions. The opaque session ID lives in
// the cookie; the verified identity is stored in the DB so logout/expiry are enforced
// server-side and a captured cookie can be revoked (unlike a self-contained JWT cookie).
//
// Lifetime model: ttl is an idle timeout that only Refresh slides (the UI calls it on
// user activity); maxLifetime caps every expiry at created_at + maxLifetime.
type SessionStore struct {
	db          *config.GateDB
	ttl         time.Duration
	maxLifetime time.Duration
	now         func() time.Time // injectable clock for tests
	stop        chan struct{}
	stopOnce    sync.Once
}

// NewSessionStore constructs a store with the given idle TTL and absolute max lifetime
// (non-positive values use the defaults) and starts a janitor that periodically purges
// expired rows. Call Stop to end the janitor.
func NewSessionStore(db *config.GateDB, ttl, maxLifetime time.Duration) *SessionStore {
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	if maxLifetime <= 0 {
		maxLifetime = defaultSessionMaxLifetime
	}
	s := &SessionStore{
		db:          db,
		ttl:         ttl,
		maxLifetime: maxLifetime,
		now:         time.Now,
		stop:        make(chan struct{}),
	}
	go s.janitorLoop()
	return s
}

// TTL returns the lifetime of a fresh session: the idle TTL, capped at the max lifetime.
func (s *SessionStore) TTL() time.Duration { return min(s.ttl, s.maxLifetime) }

// expiryFor returns the next expiry for a session created at createdAt: one idle TTL
// from now, never past the absolute lifetime.
func (s *SessionStore) expiryFor(createdAt, now time.Time) time.Time {
	exp := now.Add(s.ttl)
	if limit := createdAt.Add(s.maxLifetime); exp.After(limit) {
		return limit
	}
	return exp
}

// effectiveExpiry is the moment a stored session stops being valid: the earlier of its
// stored expires_at and created_at + maxLifetime. The absolute cap is re-applied on every
// read, not only when expires_at is written, so rows stored before the cap existed or
// before session_max_lifetime was shortened cannot outlive the configured limit.
// created_at is NOT NULL in the schema; a zero created_at (unusable) yields a limit far in
// the past, so such a row fails closed and is treated as expired.
func (s *SessionStore) effectiveExpiry(sess *model.Session) time.Time {
	exp := sess.ExpiresAt.UTC()
	if limit := sess.CreatedAt.UTC().Add(s.maxLifetime); limit.Before(exp) {
		return limit
	}
	return exp
}

// Create persists a new session for the given verified identity (and its raw OIDC id_token,
// used later as id_token_hint for RP-initiated logout) and returns its opaque ID.
func (s *SessionStore) Create(u *UserInfo, idToken string) (string, error) {
	id, err := randomString(sessionIDBytes)
	if err != nil {
		return "", err
	}
	now := s.now().UTC()
	sess := model.Session{
		ID:         id,
		Subject:    u.Subject,
		Email:      u.Email,
		Name:       u.Name,
		IDToken:    idToken,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  s.expiryFor(now, now),
	}
	if err := s.db.CreateSession(sess); err != nil {
		return "", err
	}
	return id, nil
}

// IDTokenFor returns the raw OIDC id_token stored for the given session ID, or "" when the
// session is missing or stored no token. Used ONLY by the logout path to build id_token_hint;
// the token is deliberately NOT returned by Validate, so it never reaches request context.
func (s *SessionStore) IDTokenFor(id string) string {
	if id == "" {
		return ""
	}
	sess, err := s.db.GetSession(id)
	if err != nil {
		return ""
	}
	return sess.IDToken
}

// Validate returns the identity for a live session and records activity. It returns
// (nil, false) when the session is missing or expired (see effectiveExpiry: the absolute
// lifetime applies even when the stored expires_at is later); an expired row is deleted.
// Expiry is NOT extended here — only Refresh slides the window, so background polling
// by an open but idle tab does not keep the session alive.
func (s *SessionStore) Validate(id string) (*UserInfo, bool) {
	if id == "" {
		return nil, false
	}
	sess, err := s.db.GetSession(id)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Error().Err(err).Msg("auth: session lookup failed")
		}
		return nil, false
	}
	now := s.now().UTC()
	exp := s.effectiveExpiry(sess)
	if !exp.After(now) {
		_ = s.db.DeleteSession(id)
		return nil, false
	}
	// Record activity (best-effort). The stored expiry is only ever lowered to the
	// absolute lifetime, which heals a legacy over-long expires_at on first use. Writing
	// back the expiry read above would undo a Refresh that committed in between.
	_ = s.db.RecordSessionActivity(id, now, sess.CreatedAt.UTC().Add(s.maxLifetime))
	return &UserInfo{Subject: sess.Subject, Email: sess.Email, Name: sess.Name}, true
}

// Refresh slides a live session's expiry by the idle TTL, capped at created_at + max
// lifetime, and returns the new expiry. Returns false when the session is missing or
// already expired, including past created_at + max lifetime (expired rows are deleted).
func (s *SessionStore) Refresh(id string) (time.Time, bool, error) {
	if id == "" {
		return time.Time{}, false, nil
	}
	sess, err := s.db.GetSession(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return time.Time{}, false, nil
		}
		return time.Time{}, false, err
	}
	now := s.now().UTC()
	if !s.effectiveExpiry(sess).After(now) {
		_ = s.db.DeleteSession(id)
		return time.Time{}, false, nil
	}
	// effectiveExpiry > now implies created_at + maxLifetime > now, so exp is in the future.
	exp := s.expiryFor(sess.CreatedAt.UTC(), now)
	if err := s.db.TouchSession(id, now, exp); err != nil {
		return time.Time{}, false, err
	}
	return exp, true, nil
}

// Delete removes a session (logout / revocation). Best-effort; errors are logged.
func (s *SessionStore) Delete(id string) {
	if id == "" {
		return
	}
	if err := s.db.DeleteSession(id); err != nil {
		log.Warn().Err(err).Msg("auth: session delete failed")
	}
}

// Stop ends the janitor goroutine. Safe on a nil receiver and to call repeatedly.
func (s *SessionStore) Stop() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() { close(s.stop) })
}

func (s *SessionStore) janitorLoop() {
	ticker := time.NewTicker(sessionJanitorInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := s.now().UTC()
			if n, err := s.db.DeleteExpiredSessions(now, now.Add(-s.maxLifetime)); err != nil {
				log.Warn().Err(err).Msg("auth: expired-session sweep failed")
			} else if n > 0 {
				log.Debug().Int64("removed", n).Msg("auth: swept expired sessions")
			}
		case <-s.stop:
			return
		}
	}
}
