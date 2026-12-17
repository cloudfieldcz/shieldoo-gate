package config_test

import (
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// Migration 039 must add a NOT NULL id_token column and the session must round-trip it.
func TestGateDB_SessionIDToken_RoundTrips(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	now := time.Now().UTC()
	sess := model.Session{
		ID:         "sess-1",
		Subject:    "sub-1",
		Email:      "op@example.com",
		Name:       "Op",
		IDToken:    "raw.id.token",
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(time.Hour),
	}
	require.NoError(t, db.CreateSession(sess))

	got, err := db.GetSession("sess-1")
	require.NoError(t, err)
	assert.Equal(t, "raw.id.token", got.IDToken)
}

// The janitor sweep must also remove rows past their absolute lifetime (created_at at or
// before the cutoff) even when their stored expires_at is still in the future.
func TestGateDB_DeleteExpiredSessions_CreatedBeforeCutoff_Removed(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	assertDeleteExpiredSessionsHonoursAbsoluteCutoff(t, db)
}

func TestGateDB_DeleteExpiredSessions_Postgres_CreatedBeforeCutoff_Removed(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := config.InitDB(config.DatabaseConfig{Backend: "postgres", Postgres: config.PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = db.Exec("DELETE FROM sessions WHERE id LIKE 'sweep-%'")
		db.Close()
	})
	assertDeleteExpiredSessionsHonoursAbsoluteCutoff(t, db)
}

func assertDeleteExpiredSessionsHonoursAbsoluteCutoff(t *testing.T, db *config.GateDB) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	mk := func(id string, created, expires time.Time) {
		require.NoError(t, db.CreateSession(model.Session{
			ID: id, CreatedAt: created, LastSeenAt: created, ExpiresAt: expires,
		}))
	}
	mk("sweep-live", now.Add(-time.Hour), now.Add(time.Hour))
	mk("sweep-idle-expired", now.Add(-time.Hour), now.Add(-time.Minute))
	mk("sweep-over-absolute", now.Add(-13*time.Hour), now.Add(30*24*time.Hour))

	n, err := db.DeleteExpiredSessions(now, now.Add(-12*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, int64(2), n)

	_, err = db.GetSession("sweep-live")
	assert.NoError(t, err)
	_, err = db.GetSession("sweep-idle-expired")
	assert.ErrorIs(t, err, sql.ErrNoRows)
	_, err = db.GetSession("sweep-over-absolute")
	assert.ErrorIs(t, err, sql.ErrNoRows)
}
