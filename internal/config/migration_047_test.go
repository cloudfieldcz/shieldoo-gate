package config

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func migration047Body(t *testing.T, sqlite bool) string {
	t.Helper()
	fs, dir := sqliteMigrationFS, "migrations/sqlite"
	if !sqlite {
		fs, dir = postgresMigrationFS, "migrations/postgres"
	}
	migrations, err := readMigrations(fs, dir)
	require.NoError(t, err)
	for _, m := range migrations {
		if containsMarker(m, "047_rescan_attempts") {
			return m
		}
	}
	t.Fatalf("migration 047 body not found in %s", dir)
	return ""
}

// runMigration047Test re-runs migration 047 on a migrated database and
// checks that every artifact_status column survives and rescan_attempts
// exists with default 0.
func runMigration047Test(t *testing.T, db *GateDB, body, prefix string) {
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

	_, err = db.Exec(body)
	require.NoError(t, err)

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
	runMigration047Test(t, db, migration047Body(t, true), "")

	var n int
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN ('idx_artifact_status_rescan', 'idx_artifact_status_status')`))
	assert.Equal(t, 2, n, "indexes recreated")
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
	runMigration047Test(t, db, migration047Body(t, false), prefix)
}
