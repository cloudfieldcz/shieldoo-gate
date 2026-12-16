package config

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runNPMScopedIDMigrationTest seeds legacy (pre-#412) npm rows and checks
// migration 048. ver makes the rows unique so the PostgreSQL variant can run
// against a shared scratch database.
func runNPMScopedIDMigrationTest(t *testing.T, db *GateDB, ver string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	insertArtifact := func(id, eco, name string) {
		_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			VALUES (?, ?, ?, ?, 'https://registry.npmjs.org/x', 'sha-'||?, 10, ?, ?, '/cache/x')`, id, eco, name, ver, id, now, now)
		require.NoError(t, err)
	}
	insertScan := func(id string) int64 {
		var scanID int64
		require.NoError(t, db.QueryRow(db.Rebind(`INSERT INTO scan_results (artifact_id, scanned_at, scanner_name, scanner_version, verdict, confidence, findings_json, duration_ms)
			VALUES (?, ?, 'guarddog', '1', 'CLEAN', 1, '[]', 1) RETURNING id`), id, now).Scan(&scanID))
		return scanID
	}
	insertStatus := func(id, status, reason string, scanID int64) {
		var r any
		if reason != "" {
			r = reason
		}
		_, err := db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at, last_scan_id)
			VALUES (?, ?, ?, ?, ?)`, id, status, r, now, scanID)
		require.NoError(t, err)
	}
	insertAudit := func(id string) {
		_, err := db.Exec(`INSERT INTO audit_log (ts, event_type, artifact_id, reason) VALUES (?, 'SERVED', ?, 'r')`, now, id)
		require.NoError(t, err)
	}

	cleanLegacy := "npm:foo_bar:" + ver // @foo/bar, CLEAN -> moved
	cleanNew := "npm:_3_foo_bar:" + ver
	hardLegacy := "npm:evil_pkg:" + ver // @evil/pkg, hard quarantine -> copied, legacy kept blocked
	hardNew := "npm:_4_evil_pkg:" + ver
	softLegacy := "npm__corp:corp_lib:" + ver // @corp/lib on extra index, soft quarantine
	softNew := "npm__corp:_4_corp_lib:" + ver
	unscoped := "npm:plain_pkg:" + ver // unscoped, untouched
	pypi := "pypi:@weird:" + ver       // not npm, untouched

	insertArtifact(cleanLegacy, "npm", "@foo/bar")
	cleanScan := insertScan(cleanLegacy)
	insertStatus(cleanLegacy, "CLEAN", "", cleanScan)
	insertAudit(cleanLegacy)
	_, err := db.Exec(`INSERT INTO sbom_metadata (artifact_id, format, blob_path, size_bytes, generated_at, generator) VALUES (?, 'cyclonedx-json', 'sbom/x', 1, ?, 'trivy')`, cleanLegacy, now)
	require.NoError(t, err)

	insertArtifact(hardLegacy, "npm", "@evil/pkg")
	hardScan := insertScan(hardLegacy)
	insertStatus(hardLegacy, "QUARANTINED", "integrity: upstream content changed", hardScan)

	insertArtifact(softLegacy, "npm__corp", "@corp/lib")
	softScan := insertScan(softLegacy)
	insertStatus(softLegacy, "QUARANTINED", "soft quarantine: verdict MALICIOUS meets block threshold", softScan)

	insertArtifact(unscoped, "npm", "plain_pkg")
	insertStatus(unscoped, "CLEAN", "", insertScan(unscoped))
	insertArtifact(pypi, "pypi", "@weird")

	require.NoError(t, migrateNPMScopedArtifactIDs(ctx, db.DB))
	require.NoError(t, migrateNPMScopedArtifactIDs(ctx, db.DB), "idempotent")

	exists := func(id string) bool {
		var n int
		require.NoError(t, db.QueryRow(db.Rebind(`SELECT COUNT(*) FROM artifacts WHERE id = ?`), id).Scan(&n))
		return n == 1
	}
	status := func(id string) (string, string) {
		var s string
		var r sql.NullString
		require.NoError(t, db.QueryRow(db.Rebind(`SELECT status, quarantine_reason FROM artifact_status WHERE artifact_id = ?`), id).Scan(&s, &r))
		return s, r.String
	}
	count := func(q, id string) int {
		var n int
		require.NoError(t, db.QueryRow(db.Rebind(q), id).Scan(&n))
		return n
	}

	// CLEAN scoped row: moved, legacy gone, children follow, audit untouched.
	assert.True(t, exists(cleanNew))
	assert.False(t, exists(cleanLegacy))
	s, _ := status(cleanNew)
	assert.Equal(t, "CLEAN", s)
	var name, sha string
	require.NoError(t, db.QueryRow(db.Rebind(`SELECT name, sha256 FROM artifacts WHERE id = ?`), cleanNew).Scan(&name, &sha))
	assert.Equal(t, "@foo/bar", name)
	assert.Equal(t, "sha-"+cleanLegacy, sha)
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM scan_results WHERE artifact_id = ?`, cleanNew))
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM sbom_metadata WHERE artifact_id = ?`, cleanNew))
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM audit_log WHERE artifact_id = ?`, cleanLegacy), "audit_log is append-only")
	assert.Equal(t, 0, count(`SELECT COUNT(*) FROM audit_log WHERE artifact_id = ?`, cleanNew))

	// Hard quarantine: the scoped ID inherits it, and the legacy ID (which the
	// unscoped twin evil_pkg would hit) stays blocked with the same reason.
	assert.True(t, exists(hardNew))
	assert.True(t, exists(hardLegacy))
	s, r := status(hardNew)
	assert.Equal(t, "QUARANTINED", s)
	assert.Equal(t, "integrity: upstream content changed", r)
	s, r = status(hardLegacy)
	assert.Equal(t, "QUARANTINED", s)
	assert.Equal(t, "integrity: upstream content changed", r)
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM scan_results WHERE artifact_id = ?`, hardNew))

	// Soft quarantine on an extra-index ecosystem behaves the same.
	s, r = status(softNew)
	assert.Equal(t, "QUARANTINED", s)
	assert.Contains(t, r, "soft quarantine")
	s, _ = status(softLegacy)
	assert.Equal(t, "QUARANTINED", s)

	// Unscoped npm and non-npm rows are untouched.
	assert.True(t, exists(unscoped))
	s, _ = status(unscoped)
	assert.Equal(t, "CLEAN", s)
	assert.True(t, exists(pypi))
}

func cleanupNPMScopedIDRows(t *testing.T, db *GateDB, ver string) {
	t.Helper()
	like := "%:" + ver
	for _, q := range []string{
		`DELETE FROM sbom_metadata WHERE artifact_id LIKE ?`,
		`DELETE FROM artifact_status WHERE artifact_id LIKE ?`,
		`DELETE FROM scan_results WHERE artifact_id LIKE ?`,
		`DELETE FROM artifacts WHERE id LIKE ?`,
	} {
		_, _ = db.Exec(q, like)
	}
}

func TestMigrateNPMScopedArtifactIDs_SQLite_MovesCleanKeepsQuarantineStubs(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	runNPMScopedIDMigrationTest(t, db, "1.0.0")
}

// Runs against a real PostgreSQL when SGW_TEST_POSTGRES_DSN points at a
// scratch database.
func TestMigrateNPMScopedArtifactIDs_Postgres_MovesCleanKeepsQuarantineStubs(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	defer db.Close()
	ver := fmt.Sprintf("9.%d.0", time.Now().UnixNano())
	t.Cleanup(func() { cleanupNPMScopedIDRows(t, db, ver) })
	runNPMScopedIDMigrationTest(t, db, ver)
}

func TestMigrateNPMScopedArtifactIDs_NewIDAlreadyExists_LeavesLegacyUntouched(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	now := time.Now().UTC()
	for _, id := range []string{"npm:foo_bar:1.0.0", "npm:_3_foo_bar:1.0.0"} {
		_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			VALUES (?, 'npm', '@foo/bar', '1.0.0', 'u', 's', 1, ?, ?, '')`, id, now, now)
		require.NoError(t, err)
	}
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES ('npm:foo_bar:1.0.0', 'QUARANTINED', 'manual', ?)`, now)
	require.NoError(t, err)

	require.NoError(t, migrateNPMScopedArtifactIDs(context.Background(), db.DB))

	var st string
	require.NoError(t, db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = 'npm:foo_bar:1.0.0'`).Scan(&st))
	assert.Equal(t, "QUARANTINED", st)
}

func TestDataMigrations_IncludesNPMScopedArtifactIDs(t *testing.T) {
	found := false
	for _, m := range dataMigrations {
		if m.name == "048_npm_scoped_artifact_ids" {
			found = true
		}
	}
	assert.True(t, found)
}
