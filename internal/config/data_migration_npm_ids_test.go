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
	var stubName, stubSHA string
	require.NoError(t, db.QueryRow(db.Rebind(`SELECT name, sha256 FROM artifacts WHERE id = ?`), hardLegacy).Scan(&stubName, &stubSHA))
	assert.Equal(t, "evil_pkg", stubName, "legacy stub carries the segment, not the scoped name")
	assert.Empty(t, stubSHA, "the stub must not pin the scoped package's SHA-256")
	var scopedSHA string
	require.NoError(t, db.QueryRow(db.Rebind(`SELECT sha256 FROM artifacts WHERE id = ?`), hardNew).Scan(&scopedSHA))
	assert.Equal(t, "sha-"+hardLegacy, scopedSHA, "the scoped row keeps the recorded SHA-256")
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
	// Cleanups run LIFO: registering Close first keeps the DB open for the
	// row cleanup registered below.
	t.Cleanup(func() { db.Close() })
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

// runNPMLegacyOverrideMigrationTest covers the policy_overrides part of
// migration 048: overrides created from a scoped artifact before #412 carry
// the legacy segment (foo_bar) and would now apply to the unscoped package.
func runNPMLegacyOverrideMigrationTest(t *testing.T, db *GateDB, ver string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	insertArtifact := func(id, eco, name string) {
		_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			VALUES (?, ?, ?, ?, 'u', 's', 1, ?, ?, '')`, id, eco, name, ver, now, now)
		require.NoError(t, err)
	}
	insertOverrideKind := func(eco, name, kind string, revoked bool) int64 {
		var id int64
		require.NoError(t, db.QueryRow(db.Rebind(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
			VALUES (?, ?, ?, 'version', ?, NULL, 'fp', 'admin', ?, ?) RETURNING id`), eco, name, ver, kind, now, revoked).Scan(&id))
		return id
	}
	insertOverride := func(eco, name string, revoked bool) int64 {
		return insertOverrideKind(eco, name, "allow", revoked)
	}

	// Scoped artifacts whose legacy segment an override may carry.
	insertArtifact("npm:foo_bar:"+ver, "npm", "@foo/bar")
	insertArtifact("npm__corp:corp_lib:"+ver, "npm__corp", "@corp/lib")
	insertArtifact("npm:dup_x:"+ver, "npm", "@dup/x")
	insertArtifact("npm:col_y:"+ver, "npm", "@col/y")
	// A genuine unscoped dup_x (other version) makes "dup_x" ambiguous.
	insertArtifact("npm:dup_x:0.0.1-"+ver, "npm", "dup_x")

	renamed := insertOverride("npm", "foo_bar", false)
	renamedCorp := insertOverride("npm__corp", "corp_lib", false)
	ambiguous := insertOverride("npm", "dup_x", false)
	alreadyRevoked := insertOverride("npm", "foo_bar", true)
	unrelated := insertOverride("npm", "plain_pkg", false)
	// A DENY was typed by an admin (the buggy endpoint only wrote ALLOWs), so
	// it targets the unscoped foo_bar; renaming or revoking it would loosen policy.
	deny := insertOverrideKind("npm", "foo_bar", "deny", false)
	// Renaming col_y would collide with an existing active @col/y override.
	existingScoped := insertOverride("npm", "@col/y", false)
	collides := insertOverride("npm", "col_y", false)

	require.NoError(t, migrateNPMScopedArtifactIDs(ctx, db.DB))
	require.NoError(t, migrateNPMScopedArtifactIDs(ctx, db.DB), "idempotent")

	get := func(id int64) (string, bool, string) {
		var name, reason string
		var revoked bool
		require.NoError(t, db.QueryRow(db.Rebind(`SELECT name, revoked, reason FROM policy_overrides WHERE id = ?`), id).Scan(&name, &revoked, &reason))
		return name, revoked, reason
	}
	audits := func(id int64, event string) int {
		var n int
		require.NoError(t, db.QueryRow(db.Rebind(`SELECT COUNT(*) FROM audit_log
			WHERE event_type = ? AND user_email = 'migration:048' AND metadata_json LIKE ?`),
			event, fmt.Sprintf(`{"override_id":%d,%%`, id)).Scan(&n))
		return n
	}

	name, revoked, _ := get(renamed)
	assert.Equal(t, "@foo/bar", name)
	assert.False(t, revoked)
	assert.Equal(t, 1, audits(renamed, "OVERRIDE_RENAMED"))

	name, revoked, _ = get(renamedCorp)
	assert.Equal(t, "@corp/lib", name)
	assert.False(t, revoked)
	assert.Equal(t, 1, audits(renamedCorp, "OVERRIDE_RENAMED"))

	name, revoked, reason := get(ambiguous)
	assert.Equal(t, "dup_x", name)
	assert.True(t, revoked, "ambiguous legacy override must be revoked")
	assert.Contains(t, reason, "migration 048")
	assert.Equal(t, 1, audits(ambiguous, "OVERRIDE_REVOKED"))

	name, revoked, _ = get(collides)
	assert.Equal(t, "col_y", name)
	assert.True(t, revoked, "rename collision must revoke the legacy row")
	assert.Equal(t, 1, audits(collides, "OVERRIDE_REVOKED"))
	_, revoked, _ = get(existingScoped)
	assert.False(t, revoked)

	name, _, _ = get(alreadyRevoked)
	assert.Equal(t, "foo_bar", name, "revoked rows are history, left as is")
	assert.Equal(t, 0, audits(alreadyRevoked, "OVERRIDE_RENAMED"))
	name, revoked, _ = get(deny)
	assert.Equal(t, "foo_bar", name, "DENY overrides are left as they are")
	assert.False(t, revoked)
	assert.Equal(t, 0, audits(deny, "OVERRIDE_RENAMED")+audits(deny, "OVERRIDE_REVOKED"))
	name, revoked, _ = get(unrelated)
	assert.Equal(t, "plain_pkg", name)
	assert.False(t, revoked)
}

func cleanupNPMLegacyOverrideRows(t *testing.T, db *GateDB, ver string) {
	t.Helper()
	_, _ = db.Exec(`DELETE FROM policy_overrides WHERE version = ?`, ver)
	_, _ = db.Exec(`DELETE FROM artifacts WHERE id LIKE ?`, "%"+ver)
}

func TestMigrateNPMScopedArtifactIDs_SQLite_RewritesLegacyOverrides(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	runNPMLegacyOverrideMigrationTest(t, db, "1.0.0")
}

func TestMigrateNPMScopedArtifactIDs_Postgres_RewritesLegacyOverrides(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	// Cleanups run LIFO: registering Close first keeps the DB open for the
	// row cleanup registered below.
	t.Cleanup(func() { db.Close() })
	ver := fmt.Sprintf("8.%d.0", time.Now().UnixNano())
	t.Cleanup(func() { cleanupNPMLegacyOverrideRows(t, db, ver) })
	runNPMLegacyOverrideMigrationTest(t, db, ver)
}
