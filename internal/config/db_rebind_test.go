package config

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rebindQuery uses `?` placeholders. PostgreSQL rejects a literal `?`, so a
// method that forgets to rebind fails there; SQLite accepts both forms, which
// is why the PostgreSQL variant below is the one that catches regressions.
const rebindQuery = `SELECT CAST(? AS INTEGER) AS n`

// assertGateTxRebindsAllQueryMethods runs the same `?` query through every
// query method GateTx exposes and checks each one returns the bound value.
func assertGateTxRebindsAllQueryMethods(t *testing.T, db *GateDB) {
	t.Helper()
	ctx := context.Background()
	tx, err := db.BeginTxx(ctx, nil)
	require.NoError(t, err)
	defer tx.Rollback() //nolint:errcheck

	var n int
	require.NoError(t, tx.QueryRow(rebindQuery, 1).Scan(&n), "QueryRow")
	assert.Equal(t, 1, n)
	require.NoError(t, tx.QueryRowContext(ctx, rebindQuery, 2).Scan(&n), "QueryRowContext")
	assert.Equal(t, 2, n)
	require.NoError(t, tx.QueryRowx(rebindQuery, 3).Scan(&n), "QueryRowx")
	assert.Equal(t, 3, n)
	require.NoError(t, tx.QueryRowxContext(ctx, rebindQuery, 4).Scan(&n), "QueryRowxContext")
	assert.Equal(t, 4, n)
	require.NoError(t, tx.Get(&n, rebindQuery, 5), "Get")
	assert.Equal(t, 5, n)
	require.NoError(t, tx.GetContext(ctx, &n, rebindQuery, 6), "GetContext")
	assert.Equal(t, 6, n)

	var ns []int
	require.NoError(t, tx.Select(&ns, rebindQuery, 7), "Select")
	assert.Equal(t, []int{7}, ns)
	ns = nil
	require.NoError(t, tx.SelectContext(ctx, &ns, rebindQuery, 8), "SelectContext")
	assert.Equal(t, []int{8}, ns)

	rows, err := tx.Query(rebindQuery, 9)
	require.NoError(t, err, "Query")
	require.NoError(t, rows.Close())
	rows, err = tx.QueryContext(ctx, rebindQuery, 10)
	require.NoError(t, err, "QueryContext")
	require.NoError(t, rows.Close())
	xrows, err := tx.Queryx(rebindQuery, 11)
	require.NoError(t, err, "Queryx")
	require.NoError(t, xrows.Close())
	xrows, err = tx.QueryxContext(ctx, rebindQuery, 12)
	require.NoError(t, err, "QueryxContext")
	require.NoError(t, xrows.Close())

	// An already rebound query must survive a second rebind unchanged.
	require.NoError(t, tx.QueryRowContext(ctx, tx.Rebind(rebindQuery), 13).Scan(&n), "pre-rebound query")
	assert.Equal(t, 13, n)

	// GateDB query methods that previously fell through to sqlx.
	require.NoError(t, db.QueryRowx(rebindQuery, 14).Scan(&n), "GateDB.QueryRowx")
	assert.Equal(t, 14, n)
	xrows, err = db.Queryx(rebindQuery, 15)
	require.NoError(t, err, "GateDB.Queryx")
	require.NoError(t, xrows.Close())
}

func TestGateTx_QueryMethods_SQLite_RebindPlaceholders(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	assertGateTxRebindsAllQueryMethods(t, db)
}

// Runs against a real PostgreSQL when SGW_TEST_POSTGRES_DSN points at a
// scratch database.
func TestGateTx_QueryMethods_Postgres_RebindPlaceholders(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	defer db.Close()
	assertGateTxRebindsAllQueryMethods(t, db)
}
