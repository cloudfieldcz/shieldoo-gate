package config

import (
	"embed"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

const migration046Marker = "046_rescan_extra_index_artifacts"

func migration046Body(t *testing.T, fs embed.FS, dir string) string {
	t.Helper()
	migrations, err := readMigrations(fs, dir)
	require.NoError(t, err)
	for _, m := range migrations {
		if containsMarker(m, migration046Marker) {
			return m
		}
	}
	t.Fatalf("migration 046 body not found in %s", dir)
	return ""
}

// runMigration046Test seeds extra-index and default-index artifacts, runs
// the migration body twice and checks that exactly the extra-index rows
// without scanner results were queued for a blocking rescan.
func runMigration046Test(t *testing.T, db *GateDB, body, prefix string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	type seed struct {
		suffix, eco, status, reason, scanner string
		wantQueued                           bool
	}
	seeds := []seed{
		{"npm__private:a:1.0", "npm__private", "CLEAN", "", "", true},
		{"pypi__corp:b:1.0", "pypi__corp", "SUSPICIOUS", "", "", true},
		{"maven__private:g:a:1.0:a-1.0.jar", "maven__private", "CLEAN", "", "extra-licenses", true},
		{"go__corp:example.com/m:v1.0.0", "go__corp", "CLEAN", "", "", true},
		{"npm__private:scanned:1.0", "npm__private", "CLEAN", "", "guarddog", false},
		{"npm__private:manual:1.0", "npm__private", "QUARANTINED", "manual quarantine via API", "", false},
		{"npm__private:pending:1.0", "npm__private", "PENDING_SCAN", "", "", false},
		{"npm:public:1.0", "npm", "CLEAN", "", "", false},
	}
	id := func(s seed) string { return prefix + s.suffix }
	for _, s := range seeds {
		_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			VALUES (?, ?, 'n', '1.0', '', 'sha', 1, ?, ?, '')`, id(s), s.eco, now, now)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason) VALUES (?, ?, ?)`, id(s), s.status, s.reason)
		require.NoError(t, err)
		if s.scanner != "" {
			_, err = db.Exec(`INSERT INTO scan_results (artifact_id, scanned_at, scanner_name, scanner_version, verdict, confidence, findings_json, duration_ms)
				VALUES (?, ?, ?, '1', 'CLEAN', 1, '[]', 1)`, id(s), now, s.scanner)
			require.NoError(t, err)
		}
	}

	for run := 0; run < 2; run++ {
		_, err := db.Exec(body)
		require.NoError(t, err, "run %d", run)
	}

	for _, s := range seeds {
		var st struct {
			Status string     `db:"status"`
			Reason *string    `db:"quarantine_reason"`
			Due    *time.Time `db:"rescan_due_at"`
		}
		require.NoError(t, db.Get(&st, `SELECT status, quarantine_reason, rescan_due_at FROM artifact_status WHERE artifact_id = ?`, id(s)))
		var audits int
		require.NoError(t, db.Get(&audits, `SELECT COUNT(*) FROM audit_log WHERE artifact_id = ? AND event_type = 'RESCAN_QUEUED'`, id(s)))
		if s.wantQueued {
			assert.Equal(t, "PENDING_SCAN", st.Status, s.suffix)
			require.NotNil(t, st.Reason, s.suffix)
			// The blocking scan-pending reason (model.ScanUnavailableReason):
			// the artifact is not served until the rescan completes.
			assert.Equal(t, model.ScanUnavailableReason, *st.Reason, s.suffix)
			assert.NotNil(t, st.Due, s.suffix)
			assert.Equal(t, 1, audits, "%s: one audit row, also after a second run", s.suffix)
		} else {
			assert.Equal(t, s.status, st.Status, s.suffix)
			assert.Equal(t, 0, audits, s.suffix)
		}
	}
}

func TestMigration046_SQLite_QueuesUnscannedExtraIndexArtifacts(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	runMigration046Test(t, db, migration046Body(t, sqliteMigrationFS, "migrations/sqlite"), "")
}

// Runs against a real PostgreSQL when SGW_TEST_POSTGRES_DSN points at a
// scratch database.
func TestMigration046_Postgres_QueuesUnscannedExtraIndexArtifacts(t *testing.T) {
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
		_, _ = db.Exec(`DELETE FROM scan_results WHERE artifact_id LIKE ?`, like)
		_, _ = db.Exec(`DELETE FROM artifact_status WHERE artifact_id LIKE ?`, like)
		_, _ = db.Exec(`DELETE FROM artifacts WHERE id LIKE ?`, like)
	})
	runMigration046Test(t, db, migration046Body(t, postgresMigrationFS, "migrations/postgres"), prefix)
}
