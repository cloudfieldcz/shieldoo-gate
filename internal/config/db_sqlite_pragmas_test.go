package config

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// assertPragmasOnPooledConns checks out n connections from the pool at the
// same time (so the pool must open n distinct connections) and asserts that
// the per-connection PRAGMAs are set on every one of them.
func assertPragmasOnPooledConns(t *testing.T, db *GateDB, n int) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < n; i++ {
		conn, err := db.Conn(ctx)
		require.NoError(t, err)
		defer conn.Close()

		var fk int
		require.NoError(t, conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk))
		assert.Equal(t, 1, fk, "conn %d: foreign_keys", i)

		var busy int
		require.NoError(t, conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy))
		assert.Equal(t, 5000, busy, "conn %d: busy_timeout", i)
	}
	assert.GreaterOrEqual(t, db.Stats().OpenConnections, n)
}

func TestInitSQLite_ConcurrentPooledConns_AllHavePragmas(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gate.db")
	db, err := InitDB(DatabaseConfig{Backend: "sqlite", SQLite: SQLiteConfig{Path: path}})
	require.NoError(t, err)
	defer db.Close()

	assertPragmasOnPooledConns(t, db, 5)

	var mode string
	require.NoError(t, db.QueryRow("PRAGMA journal_mode").Scan(&mode))
	assert.Equal(t, "wal", mode)
}

func TestInitSQLite_PathWithQueryParams_AllConnsHavePragmas(t *testing.T) {
	path := "file:" + filepath.Join(t.TempDir(), "gate.db") + "?cache=private&_txlock=immediate"
	db, err := InitDB(DatabaseConfig{Backend: "sqlite", SQLite: SQLiteConfig{Path: path}})
	require.NoError(t, err)
	defer db.Close()

	assertPragmasOnPooledConns(t, db, 4)
}

func TestInitSQLite_MemoryPath_AllConnsHavePragmas(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	assertPragmasOnPooledConns(t, db, 3)
}

func TestInitSQLite_DSNDisablesForeignKeys_HookStillEnforces(t *testing.T) {
	path := "file:" + filepath.Join(t.TempDir(), "gate.db") + "?_foreign_keys=off&_busy_timeout=100"
	db, err := InitDB(DatabaseConfig{Backend: "sqlite", SQLite: SQLiteConfig{Path: path}})
	require.NoError(t, err)
	defer db.Close()

	assertPragmasOnPooledConns(t, db, 3)
}
