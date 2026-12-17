package config

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func migration047PostgresBody(t *testing.T) string {
	t.Helper()
	dir := "migrations/postgres"
	migrations, err := readMigrations(postgresMigrationFS, dir)
	require.NoError(t, err)
	for _, m := range migrations {
		if containsMarker(m, "047_rescan_attempts") {
			return m
		}
	}
	t.Fatalf("migration 047 body not found in %s", dir)
	return ""
}

// runMigration047Test seeds a row, applies migration 047 and checks that every artifact_status column survives and rescan_attempts
// exists with default 0.
func runMigration047Test(t *testing.T, db *GateDB, apply func(), prefix string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	id := prefix + "npm:a:1.0"
	_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES (?, 'npm', 'a', '1.0', '', 'sha', 1, ?, ?, '')`, id, now, now)
	require.NoError(t, err)
	var scanID int64
	require.NoError(t, db.QueryRow(`INSERT INTO scan_results (artifact_id, scanned_at, scanner_name, scanner_version, verdict, confidence, findings_json, duration_ms)
		VALUES (?, ?, 'guarddog', '1', 'CLEAN', 1, '[]', 1) RETURNING id`, id, now).Scan(&scanID))
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at, released_at, rescan_due_at, last_scan_id)
		VALUES (?, 'QUARANTINED', 'manual quarantine via API', ?, ?, ?, ?)`, id, now, now, now, scanID)
	require.NoError(t, err)

	apply()

	var got struct {
		Status   string    `db:"status"`
		Reason   string    `db:"quarantine_reason"`
		QAt      time.Time `db:"quarantined_at"`
		RelAt    time.Time `db:"released_at"`
		DueAt    time.Time `db:"rescan_due_at"`
		LastScan int64     `db:"last_scan_id"`
		Attempts int       `db:"rescan_attempts"`
	}
	require.NoError(t, db.Get(&got, `SELECT status, quarantine_reason, quarantined_at, released_at, rescan_due_at, last_scan_id, rescan_attempts
		FROM artifact_status WHERE artifact_id = ?`, id))
	assert.Equal(t, "QUARANTINED", got.Status)
	assert.Equal(t, "manual quarantine via API", got.Reason)
	assert.True(t, got.QAt.Equal(now) && got.RelAt.Equal(now) && got.DueAt.Equal(now), "timestamps kept: %+v", got)
	assert.Equal(t, scanID, got.LastScan)
	assert.Equal(t, 0, got.Attempts)
}

func TestMigration047_SQLite_AddsRescanAttemptsKeepsRows(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	rewindTo046(t, db)
	runMigration047Test(t, db, func() {
		require.NoError(t, runMigrations(db.DB, sqliteMigrationFS, "migrations/sqlite"))
	}, "")
	assertRescanAttemptsColumn(t, db)
}

// rewindTo046 puts a migrated in-memory database back to the schema before
// migration 047. db must hold a single connection.
func rewindTo046(t *testing.T, db *GateDB) {
	t.Helper()
	_, err := db.Exec(`ALTER TABLE artifact_status DROP COLUMN rescan_attempts`)
	require.NoError(t, err)
	_, err = db.Exec(`DELETE FROM schema_migrations WHERE version = 47`)
	require.NoError(t, err)
}

func assertRescanAttemptsColumn(t *testing.T, db *GateDB) {
	t.Helper()
	var n int
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM pragma_table_info('artifact_status') WHERE name = 'rescan_attempts'`))
	assert.Equal(t, 1, n)
}

// A leftover artifact_status row whose artifact is gone (possible before
// foreign keys were enforced on every pooled connection) must survive
// migration 047: a hard-quarantine row keeps a re-fetch blocked.
func TestMigration047_SQLite_OrphanedStatusRow_MigratesAndIsKept(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	rewindTo046(t, db)
	_, err = db.Exec(`PRAGMA foreign_keys = OFF`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason) VALUES ('npm:gone:1.0', 'QUARANTINED', 'manual quarantine via API')`)
	require.NoError(t, err)
	_, err = db.Exec(`PRAGMA foreign_keys = ON`)
	require.NoError(t, err)

	require.NoError(t, runMigrations(db.DB, sqliteMigrationFS, "migrations/sqlite"))

	assertRescanAttemptsColumn(t, db)
	var status, reason string
	require.NoError(t, db.QueryRow(`SELECT status, quarantine_reason FROM artifact_status WHERE artifact_id = 'npm:gone:1.0'`).Scan(&status, &reason))
	assert.Equal(t, "QUARANTINED", status)
	assert.Equal(t, "manual quarantine via API", reason)
}

func TestMigration047_Postgres_AddsRescanAttemptsKeepsRows(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	prefix := fmt.Sprintf("t%d-", time.Now().UnixNano())
	t.Cleanup(func() {
		like := prefix + "%"
		_, _ = db.Exec(`DELETE FROM artifact_status WHERE artifact_id LIKE ?`, like)
		_, _ = db.Exec(`DELETE FROM scan_results WHERE artifact_id LIKE ?`, like)
		_, _ = db.Exec(`DELETE FROM artifacts WHERE id LIKE ?`, like)
	})
	body := migration047PostgresBody(t)
	runMigration047Test(t, db, func() {
		_, err := db.Exec(body)
		require.NoError(t, err)
	}, prefix)
}

// The hook is keyed on the file index; it must point at 047_rescan_attempts.
func TestSchemaHooks_SQLite047_MatchesMigrationFile(t *testing.T) {
	migrations, err := readMigrations(sqliteMigrationFS, "migrations/sqlite")
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(migrations), 47)
	assert.True(t, containsMarker(migrations[46], "047_rescan_attempts"))
	assert.NotNil(t, schemaHooks["migrations/sqlite"][47])
}

func TestAddSQLiteColumnFunc_ExistingColumn_NoOp(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	hook := addSQLiteColumnFunc("artifact_status", "rescan_attempts", "INTEGER NOT NULL DEFAULT 0")
	require.NoError(t, hook(db.DB))
	require.NoError(t, hook(db.DB))
	assertRescanAttemptsColumn(t, db)
}
