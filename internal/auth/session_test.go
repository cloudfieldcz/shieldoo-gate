package auth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

func newSessionStore(t *testing.T) *SessionStore {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	s := NewSessionStore(db, time.Hour, 3*time.Hour)
	t.Cleanup(s.Stop)
	return s
}

func TestSessionStore_CreateAndValidate(t *testing.T) {
	s := newSessionStore(t)
	id, err := s.Create(&UserInfo{Subject: "sub-1", Email: "op@example.com", Name: "Op"}, "")
	require.NoError(t, err)
	require.NotEmpty(t, id)

	u, ok := s.Validate(id)
	require.True(t, ok)
	assert.Equal(t, "sub-1", u.Subject)
	assert.Equal(t, "op@example.com", u.Email)
}

func TestSessionStore_CreateWithIDToken_RoundTrips(t *testing.T) {
	s := newSessionStore(t)
	id, err := s.Create(&UserInfo{Subject: "sub-1", Email: "op@example.com", Name: "Op"}, "raw.id.token")
	require.NoError(t, err)

	assert.Equal(t, "raw.id.token", s.IDTokenFor(id))
	assert.Equal(t, "", s.IDTokenFor("does-not-exist"))
}

func TestSessionStore_UnknownID_Invalid(t *testing.T) {
	s := newSessionStore(t)
	u, ok := s.Validate("does-not-exist")
	assert.False(t, ok)
	assert.Nil(t, u)
	// Empty ID must never validate.
	_, ok = s.Validate("")
	assert.False(t, ok)
}

func TestSessionStore_Expired_IsInvalidAndDeleted(t *testing.T) {
	s := newSessionStore(t)
	base := time.Unix(1_700_000_000, 0).UTC()
	s.now = func() time.Time { return base }

	id, err := s.Create(&UserInfo{Email: "op@example.com"}, "")
	require.NoError(t, err)

	// Jump past the TTL.
	s.now = func() time.Time { return base.Add(2 * time.Hour) }
	_, ok := s.Validate(id)
	assert.False(t, ok, "expired session must not validate")

	// The expired row must have been deleted (reset clock; still gone).
	s.now = func() time.Time { return base }
	_, ok = s.Validate(id)
	assert.False(t, ok, "expired session must be purged on validate")
}

func TestSessionStore_Delete_RevokesImmediately(t *testing.T) {
	s := newSessionStore(t)
	id, err := s.Create(&UserInfo{Email: "op@example.com"}, "")
	require.NoError(t, err)

	s.Delete(id)
	_, ok := s.Validate(id)
	assert.False(t, ok, "deleted session must be revoked at once (logout)")
}

func TestSessionStore_Refresh_SlidesExpiry(t *testing.T) {
	s := newSessionStore(t)
	base := time.Unix(1_700_000_000, 0).UTC()
	s.now = func() time.Time { return base }

	id, err := s.Create(&UserInfo{Email: "op@example.com"}, "")
	require.NoError(t, err)

	// Just before original expiry, refresh extends the window by another TTL.
	s.now = func() time.Time { return base.Add(59 * time.Minute) }
	exp, ok, err := s.Refresh(id)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, base.Add(119*time.Minute), exp)

	// Past the ORIGINAL expiry but within the refreshed window — still valid.
	s.now = func() time.Time { return base.Add(90 * time.Minute) }
	_, ok = s.Validate(id)
	assert.True(t, ok, "refreshed session should still be valid past original expiry")
}

func TestSessionStore_Refresh_ExpiredFails(t *testing.T) {
	s := newSessionStore(t)
	base := time.Unix(1_700_000_000, 0).UTC()
	s.now = func() time.Time { return base }
	id, err := s.Create(&UserInfo{Email: "op@example.com"}, "")
	require.NoError(t, err)

	s.now = func() time.Time { return base.Add(2 * time.Hour) }
	_, ok, err := s.Refresh(id)
	require.NoError(t, err)
	assert.False(t, ok, "expired session cannot be refreshed")
}

func TestSessionStore_Refresh_CappedAtMaxLifetime_ExpiresAtCap(t *testing.T) {
	s := newSessionStore(t) // ttl 1h, max lifetime 3h
	base := time.Unix(1_700_000_000, 0).UTC()
	s.now = func() time.Time { return base }
	id, err := s.Create(&UserInfo{Email: "op@example.com"}, "")
	require.NoError(t, err)

	// An active user refreshing every 50 minutes stays signed in...
	for _, at := range []time.Duration{50 * time.Minute, 100 * time.Minute, 150 * time.Minute} {
		s.now = func() time.Time { return base.Add(at) }
		_, ok, err := s.Refresh(id)
		require.NoError(t, err)
		require.True(t, ok, "refresh at %s", at)
	}
	// ...but the last refresh cannot slide past created_at + max lifetime.
	s.now = func() time.Time { return base.Add(170 * time.Minute) }
	exp, ok, err := s.Refresh(id)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, base.Add(3*time.Hour), exp, "expiry must be capped at the absolute lifetime")

	s.now = func() time.Time { return base.Add(3*time.Hour + time.Second) }
	_, ok = s.Validate(id)
	assert.False(t, ok, "session must expire at the absolute lifetime despite activity")
}

func TestSessionStore_Idle_ExpiresAfterTTL(t *testing.T) {
	s := newSessionStore(t)
	base := time.Unix(1_700_000_000, 0).UTC()
	s.now = func() time.Time { return base }
	id, err := s.Create(&UserInfo{Email: "op@example.com"}, "")
	require.NoError(t, err)

	// Plain requests (e.g. background polling) do not slide the window.
	s.now = func() time.Time { return base.Add(30 * time.Minute) }
	_, ok := s.Validate(id)
	require.True(t, ok)
	s.now = func() time.Time { return base.Add(61 * time.Minute) }
	_, ok = s.Validate(id)
	assert.False(t, ok, "a session without refresh must expire after the idle TTL")
}

func TestSessionStore_Create_MaxLifetimeBelowTTL_CapsExpiry(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	s := NewSessionStore(db, time.Hour, 20*time.Minute)
	t.Cleanup(s.Stop)
	base := time.Unix(1_700_000_000, 0).UTC()
	s.now = func() time.Time { return base }

	id, err := s.Create(&UserInfo{Email: "op@example.com"}, "")
	require.NoError(t, err)
	assert.Equal(t, 20*time.Minute, s.TTL(), "cookie lifetime must not exceed the absolute lifetime")

	s.now = func() time.Time { return base.Add(21 * time.Minute) }
	_, ok := s.Validate(id)
	assert.False(t, ok)
}

func TestNewSessionStore_ZeroDurations_UseDefaults(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	s := NewSessionStore(db, 0, 0)
	t.Cleanup(s.Stop)
	assert.Equal(t, defaultSessionTTL, s.ttl)
	assert.Equal(t, defaultSessionMaxLifetime, s.maxLifetime)
}

// newSessionStoreOn builds a store over an existing DB so a test can simulate a restart
// with a different lifetime configuration against the same session rows.
func newSessionStoreOn(t *testing.T, db *config.GateDB, ttl, maxLifetime time.Duration, now time.Time) *SessionStore {
	t.Helper()
	s := NewSessionStore(db, ttl, maxLifetime)
	t.Cleanup(s.Stop)
	s.now = func() time.Time { return now }
	return s
}

// insertLegacySession writes a session row directly, the way a pre-upgrade build (no
// absolute lifetime cap) could have stored it: expires_at far beyond created_at.
func insertLegacySession(t *testing.T, db *config.GateDB, id string, createdAt, expiresAt time.Time) {
	t.Helper()
	require.NoError(t, db.CreateSession(model.Session{
		ID: id, Subject: "sub-legacy", Email: "op@example.com",
		CreatedAt: createdAt, LastSeenAt: createdAt, ExpiresAt: expiresAt,
	}))
}

func TestSessionStore_Validate_LegacyExpiryBeyondMaxLifetime_RejectedAndDeleted(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	base := time.Unix(1_700_000_000, 0).UTC()
	// Pre-upgrade row: created at base, stored expiry 30 days out.
	insertLegacySession(t, db, "legacy", base, base.Add(30*24*time.Hour))

	// Now 13h after login with a 12h absolute lifetime: past the cap, well before expires_at.
	s := newSessionStoreOn(t, db, 15*time.Minute, 12*time.Hour, base.Add(13*time.Hour))
	_, ok := s.Validate("legacy")
	assert.False(t, ok, "a session past created_at + max lifetime must not validate")

	_, err = db.GetSession("legacy")
	assert.Error(t, err, "the over-limit row must be deleted")
}

func TestSessionStore_Validate_MaxLifetimeShortened_RejectsOlderSession(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	base := time.Unix(1_700_000_000, 0).UTC()

	// Created under ttl 24h / max 48h -> expires_at = base+24h.
	before := newSessionStoreOn(t, db, 24*time.Hour, 48*time.Hour, base)
	id, err := before.Create(&UserInfo{Email: "op@example.com"}, "")
	require.NoError(t, err)

	// Restarted with max lifetime 2h; 3h after login the stored expiry is still in the future.
	after := newSessionStoreOn(t, db, time.Hour, 2*time.Hour, base.Add(3*time.Hour))
	_, ok := after.Validate(id)
	assert.False(t, ok, "shortening session_max_lifetime must apply to existing sessions")
}

func TestSessionStore_Validate_LegacyWithinMaxLifetime_ClampsStoredExpiry(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	base := time.Unix(1_700_000_000, 0).UTC()
	insertLegacySession(t, db, "legacy", base, base.Add(30*24*time.Hour))

	s := newSessionStoreOn(t, db, 15*time.Minute, 12*time.Hour, base.Add(time.Hour))
	_, ok := s.Validate("legacy")
	require.True(t, ok, "within the absolute lifetime the session is still live")

	got, err := db.GetSession("legacy")
	require.NoError(t, err)
	assert.True(t, got.ExpiresAt.Equal(base.Add(12*time.Hour)),
		"the stored expiry must be clamped to created_at + max lifetime, got %s", got.ExpiresAt)
}

func TestSessionStore_Refresh_LegacyAtMaxLifetime_Fails(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	base := time.Unix(1_700_000_000, 0).UTC()
	insertLegacySession(t, db, "legacy", base, base.Add(30*24*time.Hour))

	// Exactly at created_at + max lifetime.
	s := newSessionStoreOn(t, db, 15*time.Minute, 12*time.Hour, base.Add(12*time.Hour))
	exp, ok, err := s.Refresh("legacy")
	require.NoError(t, err)
	assert.False(t, ok, "a session at its absolute limit cannot be refreshed")
	assert.True(t, exp.IsZero())

	_, err = db.GetSession("legacy")
	assert.Error(t, err, "the over-limit row must be deleted")
}

func TestSessionStore_Refresh_LegacyPastMaxLifetime_NeverReturnsPastExpiry(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	base := time.Unix(1_700_000_000, 0).UTC()
	insertLegacySession(t, db, "legacy", base, base.Add(30*24*time.Hour))

	now := base.Add(20 * time.Hour)
	s := newSessionStoreOn(t, db, 15*time.Minute, 12*time.Hour, now)
	exp, ok, err := s.Refresh("legacy")
	require.NoError(t, err)
	assert.False(t, ok, "refresh must not report success for a session past its absolute limit")
	assert.True(t, exp.IsZero(), "a failed refresh must not report an expiry")
}

func TestSessionStore_ZeroCreatedAt_TreatedAsExpired(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	base := time.Unix(1_700_000_000, 0).UTC()
	insertLegacySession(t, db, "zero", time.Time{}, base.Add(time.Hour))

	s := newSessionStoreOn(t, db, 15*time.Minute, 12*time.Hour, base)
	_, ok := s.Validate("zero")
	assert.False(t, ok, "a row without a usable created_at fails closed")
}

func TestSessionStore_EffectiveExpiry_EarlierOfStoredAndAbsolute(t *testing.T) {
	s := &SessionStore{ttl: time.Hour, maxLifetime: 3 * time.Hour}
	base := time.Unix(1_700_000_000, 0).UTC()
	assert.Equal(t, base.Add(3*time.Hour),
		s.effectiveExpiry(&model.Session{CreatedAt: base, ExpiresAt: base.Add(100 * time.Hour)}))
	assert.Equal(t, base.Add(time.Hour),
		s.effectiveExpiry(&model.Session{CreatedAt: base, ExpiresAt: base.Add(time.Hour)}))
}

// A Refresh that lands between Validate's read and its write must not be undone:
// Validate only ever lowers expires_at (to the absolute cap), never writes back the
// older value it read.
func TestSessionStore_Validate_ConcurrentRefresh_KeepsRefreshedExpiry(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	base := time.Unix(1_700_000_000, 0).UTC()
	insertLegacySession(t, db, "race", base, base.Add(time.Hour))

	s := newSessionStoreOn(t, db, time.Hour, 3*time.Hour, base)
	refreshed := base.Add(90 * time.Minute)
	// s.now runs after Validate's GetSession and before its write: inject the Refresh there.
	s.now = func() time.Time {
		require.NoError(t, db.TouchSession("race", base.Add(30*time.Minute), refreshed))
		return base.Add(30 * time.Minute)
	}
	_, ok := s.Validate("race")
	require.True(t, ok)

	got, err := db.GetSession("race")
	require.NoError(t, err)
	assert.True(t, got.ExpiresAt.Equal(refreshed),
		"Validate must not overwrite a concurrent Refresh, got %s", got.ExpiresAt)
}
