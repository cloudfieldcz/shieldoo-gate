package config

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Refs #406.

func nugetFixtureArtifact(t *testing.T, db *GateDB, id, eco, name, version, sha string, cachedAt time.Time) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES (?, ?, ?, ?, 'https://up/x', ?, 1, ?, ?, '/c/x')`, id, eco, name, version, sha, cachedAt, cachedAt)
	require.NoError(t, err)
}

func nugetFixtureStatus(t *testing.T, db *GateDB, id, status, reason string) {
	t.Helper()
	var r any
	if reason != "" {
		r = reason
	}
	_, err := db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason) VALUES (?, ?, ?)`, id, status, r)
	require.NoError(t, err)
}

type nugetStatus struct {
	Status string `db:"status"`
	Reason string `db:"reason"`
}

func runNuGetCanonicalMigrationTest(t *testing.T, db *GateDB) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	older := now.Add(-time.Hour)

	var projectID int64
	require.NoError(t, db.QueryRow(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
		VALUES ('nuget-mig', '', '', ?, 'test', TRUE) RETURNING id`, now).Scan(&projectID))

	// Group A: legacy hard (manual) quarantine + canonical CLEAN row.
	nugetFixtureArtifact(t, db, "nuget:Foo.Lib:1.0.0-RC1", "nuget", "Foo.Lib", "1.0.0-RC1", "sha-old", older)
	nugetFixtureArtifact(t, db, "nuget:foo.lib:1.0.0-rc1", "nuget", "foo.lib", "1.0.0-rc1", "sha-new", now)
	nugetFixtureStatus(t, db, "nuget:Foo.Lib:1.0.0-RC1", "QUARANTINED", "manual quarantine: reported")
	nugetFixtureStatus(t, db, "nuget:foo.lib:1.0.0-rc1", "CLEAN", "")
	// Group B: soft + hard (threat feed), no canonical row yet.
	nugetFixtureArtifact(t, db, "nuget:Bar:2.0.0", "nuget", "Bar", "2.0.0", "sha-bar1", older)
	nugetFixtureArtifact(t, db, "nuget:BAR:2.0.0", "nuget", "BAR", "2.0.0", "sha-bar2", now)
	nugetFixtureStatus(t, db, "nuget:Bar:2.0.0", "QUARANTINED", "soft quarantine: scanner verdict")
	nugetFixtureStatus(t, db, "nuget:BAR:2.0.0", "QUARANTINED", "threat feed: known bad")
	// Group C: namespaced index, CLEAN + soft quarantine.
	nugetFixtureArtifact(t, db, "nuget__corp:Corp.Lib:3.0.0-Beta", "nuget__corp", "Corp.Lib", "3.0.0-Beta", "sha-c1", now)
	nugetFixtureArtifact(t, db, "nuget__corp:CORP.LIB:3.0.0-beta", "nuget__corp", "CORP.LIB", "3.0.0-beta", "sha-c2", older)
	nugetFixtureStatus(t, db, "nuget__corp:Corp.Lib:3.0.0-Beta", "CLEAN", "")
	nugetFixtureStatus(t, db, "nuget__corp:CORP.LIB:3.0.0-beta", "QUARANTINED", "soft quarantine: suspicious")
	// Group D: one legacy row, plain rename.
	nugetFixtureArtifact(t, db, "nuget:Single:1.0.0", "nuget", "Single", "1.0.0", "sha-single", now)
	nugetFixtureStatus(t, db, "nuget:Single:1.0.0", "CLEAN", "")
	// npm is case-sensitive: untouched.
	nugetFixtureArtifact(t, db, "npm:Foo:1.0.0-RC1", "npm", "Foo", "1.0.0-RC1", "sha-npm", now)

	// Children of group A.
	for _, id := range []string{"nuget:Foo.Lib:1.0.0-RC1", "nuget:foo.lib:1.0.0-rc1"} {
		_, err := db.Exec(`INSERT INTO scan_results (artifact_id, scanned_at, scanner_name, scanner_version, verdict, confidence, findings_json, duration_ms)
			VALUES (?, ?, 'trivy', '1', 'CLEAN', 1, '[]', 1)`, id, now)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO artifact_project_usage (artifact_id, project_id, first_used_at, last_used_at, use_count)
			VALUES (?, ?, ?, ?, 2)`, id, projectID, now, now)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO sbom_metadata (artifact_id, format, blob_path, size_bytes, generated_at, generator)
			VALUES (?, 'cyclonedx-json', ?, 1, ?, 'trivy')`, id, "sbom/"+id, now)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO version_diff_results (artifact_id, previous_artifact, diff_at, verdict, findings_json, ai_model_used, ai_prompt_version)
			VALUES (?, 'nuget:Single:1.0.0', ?, 'CLEAN', '[]', 'm', 'p')`, id, now)
		require.NoError(t, err)
	}
	// tag_digest_history: one duplicate after folding, one plain rename.
	for _, r := range [][3]string{{"Foo.Lib", "1.0.0-RC1", "d1"}, {"foo.lib", "1.0.0-rc1", "d1"}, {"Foo.Lib", "1.0.0-RC1", "d2"}} {
		_, err := db.Exec(`INSERT INTO tag_digest_history (ecosystem, name, tag_or_version, digest) VALUES ('nuget', ?, ?, ?)`, r[0], r[1], r[2])
		require.NoError(t, err)
	}
	// Overrides: legacy RC1 + canonical rc1, both active (the index did not
	// fold versions before 049).
	_, err := db.Exec(`DROP INDEX IF EXISTS idx_policy_overrides_unique_active`)
	require.NoError(t, err)
	for _, v := range []string{"1.0.0-RC1", "1.0.0-rc1"} {
		_, err := db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, revoked)
			VALUES ('nuget', 'foo.lib', ?, 'version', ?, 'allow', 'ok', 'test', ?, FALSE)`, v, projectID, now)
		require.NoError(t, err)
	}

	require.NoError(t, migrateNuGetCanonicalArtifactIDs(ctx, db.DB))

	// Artifacts: only canonical NuGet IDs remain; npm untouched.
	var ids []string
	require.NoError(t, db.Select(&ids, `SELECT id FROM artifacts ORDER BY id`))
	assert.Equal(t, []string{"npm:Foo:1.0.0-RC1", "nuget:bar:2.0.0", "nuget:foo.lib:1.0.0-rc1", "nuget:single:1.0.0", "nuget__corp:corp.lib:3.0.0-beta"}, ids)
	var name, version, sha string
	require.NoError(t, db.QueryRow(`SELECT name, version, sha256 FROM artifacts WHERE id = 'nuget:foo.lib:1.0.0-rc1'`).Scan(&name, &version, &sha))
	assert.Equal(t, "foo.lib", name)
	assert.Equal(t, "1.0.0-rc1", version)
	assert.Equal(t, "sha-new", sha, "the row already stored under the canonical ID survives")
	require.NoError(t, db.QueryRow(`SELECT name, version, sha256 FROM artifacts WHERE id = 'nuget:bar:2.0.0'`).Scan(&name, &version, &sha))
	assert.Equal(t, "bar", name)
	assert.Equal(t, "sha-bar2", sha, "without a canonical row the most recently cached legacy row is copied")

	status := func(id string) nugetStatus {
		var s nugetStatus
		require.NoError(t, db.Get(&s, `SELECT status, COALESCE(quarantine_reason, '') AS reason FROM artifact_status WHERE artifact_id = ?`, id))
		return s
	}
	assert.Equal(t, nugetStatus{"QUARANTINED", "manual quarantine: reported"}, status("nuget:foo.lib:1.0.0-rc1"), "hard quarantine beats CLEAN")
	assert.Equal(t, nugetStatus{"QUARANTINED", "threat feed: known bad"}, status("nuget:bar:2.0.0"), "hard quarantine beats soft")
	assert.Equal(t, nugetStatus{"QUARANTINED", "soft quarantine: suspicious"}, status("nuget__corp:corp.lib:3.0.0-beta"), "soft quarantine beats CLEAN")
	assert.Equal(t, nugetStatus{"CLEAN", ""}, status("nuget:single:1.0.0"))
	var n int
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM artifact_status`))
	assert.Equal(t, 4, n)

	// Children.
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM scan_results WHERE artifact_id = 'nuget:foo.lib:1.0.0-rc1'`))
	assert.Equal(t, 2, n, "scan history of both spellings is kept")
	var useCount int
	require.NoError(t, db.Get(&useCount, `SELECT use_count FROM artifact_project_usage WHERE artifact_id = 'nuget:foo.lib:1.0.0-rc1' AND project_id = ?`, projectID))
	assert.Equal(t, 4, useCount)
	var blob string
	require.NoError(t, db.Get(&blob, `SELECT blob_path FROM sbom_metadata WHERE artifact_id = 'nuget:foo.lib:1.0.0-rc1'`))
	assert.Equal(t, "sbom/nuget:foo.lib:1.0.0-rc1", blob)
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM sbom_metadata`))
	assert.Equal(t, 1, n)
	var diffs []string
	require.NoError(t, db.Select(&diffs, `SELECT artifact_id || '>' || previous_artifact FROM version_diff_results`))
	assert.Equal(t, []string{"nuget:foo.lib:1.0.0-rc1>nuget:single:1.0.0"}, diffs, "duplicate diff dropped, previous_artifact repointed")

	var tags []string
	require.NoError(t, db.Select(&tags, `SELECT name || '/' || tag_or_version || '/' || digest FROM tag_digest_history ORDER BY digest`))
	assert.Equal(t, []string{"foo.lib/1.0.0-rc1/d1", "foo.lib/1.0.0-rc1/d2"}, tags)

	// Overrides: one active canonical row, the other revoked + audited.
	var active []string
	require.NoError(t, db.Select(&active, `SELECT version FROM policy_overrides WHERE revoked = FALSE AND project_id = ?`, projectID))
	assert.Equal(t, []string{"1.0.0-rc1"}, active)
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM audit_log WHERE event_type = 'OVERRIDE_REVOKED' AND user_email = 'migration:049'`))
	assert.Equal(t, 1, n)
	// The rebuilt index folds NuGet versions.
	_, err = db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, revoked)
		VALUES ('nuget', 'foo.lib', '1.0.0-RC1', 'version', ?, 'allow', 'dup', 'test', ?, FALSE)`, projectID, now)
	assert.Error(t, err, "unique index must reject a case-variant NuGet version")

	// Audit: one ARTIFACT_DELETED per legacy ID; audit_log is never rewritten.
	var legacyAudit []string
	require.NoError(t, db.Select(&legacyAudit, `SELECT artifact_id FROM audit_log WHERE event_type = 'ARTIFACT_DELETED' AND user_email = 'migration:049' ORDER BY artifact_id`))
	assert.Equal(t, []string{"nuget:BAR:2.0.0", "nuget:Bar:2.0.0", "nuget:Foo.Lib:1.0.0-RC1", "nuget:Single:1.0.0",
		"nuget__corp:CORP.LIB:3.0.0-beta", "nuget__corp:Corp.Lib:3.0.0-Beta"}, legacyAudit)

	// Idempotent.
	require.NoError(t, migrateNuGetCanonicalArtifactIDs(ctx, db.DB))
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM audit_log WHERE user_email = 'migration:049'`))
	assert.Equal(t, 7, n)
}

func TestMigrateNuGetCanonicalArtifactIDs_SQLite_MergesMostRestrictive(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	runNuGetCanonicalMigrationTest(t, db)
}

func TestMigrateNuGetCanonicalArtifactIDs_Postgres_MergesMostRestrictive(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: scratchPostgresDSN(t, dsn)}})
	require.NoError(t, err)
	defer db.Close()
	runNuGetCanonicalMigrationTest(t, db)
}

func TestStatusRestrictiveness_HardOutranksEverything(t *testing.T) {
	row := func(status, reason string) nugetStatusRow {
		r := nugetStatusRow{Status: status}
		r.Reason.String, r.Reason.Valid = reason, reason != ""
		return r
	}
	order := []nugetStatusRow{
		row("CLEAN", ""),
		row("UNKNOWN", ""),
		row("PENDING_SCAN", ""),
		row("SUSPICIOUS", ""),
		row("PENDING_SCAN", "scan pending: required scanner unavailable"),
		row("QUARANTINED", "soft quarantine: x"),
		row("QUARANTINED", "manual quarantine: x"),
	}
	for i := 1; i < len(order); i++ {
		assert.Greater(t, statusRestrictiveness(order[i]), statusRestrictiveness(order[i-1]), "%v vs %v", order[i], order[i-1])
	}
	assert.Equal(t, statusRestrictiveness(row("QUARANTINED", "")), statusRestrictiveness(row("QUARANTINED", "manual quarantine: x")),
		"an empty reason is a hard quarantine")
}

// FA5 review: PostgreSQL LOWER folds non-ASCII letters, Go asciiLower does
// not. Two NuGet overrides `Ÿ.lib` and `ÿ.lib` stay distinct after the Go
// canonicalisation but collide on the index expression on PostgreSQL. 045
// must revoke one (with an audit row) instead of failing CREATE UNIQUE INDEX
// and crash-looping startup. SQLite LOWER is ASCII-only: both stay active.
func runIndexNonASCIICollisionTest(t *testing.T, db *GateDB) {
	ctx := context.Background()
	now := time.Now().UTC()
	var projectID int64
	require.NoError(t, db.QueryRow(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
		VALUES ('nonascii', '', '', ?, 'test', TRUE) RETURNING id`, now).Scan(&projectID))
	_, err := db.Exec(`DROP INDEX IF EXISTS idx_policy_overrides_unique_active`)
	require.NoError(t, err)
	for _, name := range []string{"Ÿ.lib", "ÿ.lib"} {
		_, err := db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, revoked)
			VALUES ('nuget', ?, '', 'package', ?, 'allow', 'r', 'test', ?, FALSE)`, name, projectID, now)
		require.NoError(t, err)
	}

	require.NoError(t, migrateOverrideUniqueIndexCanonicalName(ctx, db.DB))

	var active, audits int
	require.NoError(t, db.Get(&active, `SELECT COUNT(*) FROM policy_overrides WHERE revoked = FALSE AND project_id = ?`, projectID))
	require.NoError(t, db.Get(&audits, `SELECT COUNT(*) FROM audit_log WHERE event_type = 'OVERRIDE_REVOKED' AND user_email = 'migration:045' AND project_id = ?`, projectID))
	if db.DriverName() == "postgres" {
		assert.Equal(t, 1, active, "the database folds both names onto one index key: one is revoked")
		assert.Equal(t, 1, audits)
	} else {
		assert.Equal(t, 2, active, "SQLite LOWER is ASCII-only: no collision")
		assert.Equal(t, 0, audits)
	}
	var n int
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM policy_overrides WHERE id IS NOT NULL`))
	assert.Equal(t, 2, n, "revoked, never deleted")
}

func TestMigrateOverrideUniqueIndexCanonicalName_SQLite_NonASCIINoCollision(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	runIndexNonASCIICollisionTest(t, db)
}

func TestMigrateOverrideUniqueIndexCanonicalName_Postgres_NonASCIICollisionRevoked(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: scratchPostgresDSN(t, dsn)}})
	require.NoError(t, err)
	defer db.Close()
	runIndexNonASCIICollisionTest(t, db)
}

func TestDataMigrations_NuGetCanonicalRunsAfterUniqueIndex(t *testing.T) {
	pos := map[string]int{}
	for i, m := range dataMigrations {
		pos[m.name] = i
	}
	require.Contains(t, pos, "049_nuget_canonical_artifact_ids")
	assert.Greater(t, pos["049_nuget_canonical_artifact_ids"], pos["045_override_unique_index_canonical_name"])
}

// Security review of #406: QuarantineBlocks treats a PENDING_SCAN row with a
// hard (non-soft, non scanner-outage) reason as non-overridable, so the merge
// must not let a soft quarantine outrank it.
func TestStatusRestrictiveness_PendingScanHardReason_RanksAsHard(t *testing.T) {
	row := func(status, reason string) nugetStatusRow {
		r := nugetStatusRow{Status: status}
		r.Reason.String, r.Reason.Valid = reason, reason != ""
		return r
	}
	hard := statusRestrictiveness(row("QUARANTINED", "manual quarantine: x"))
	assert.Equal(t, hard, statusRestrictiveness(row("PENDING_SCAN", "manual quarantine: x")))
	assert.Equal(t, hard, statusRestrictiveness(row("PENDING_SCAN", "threat feed: x")))
	assert.Greater(t, statusRestrictiveness(row("PENDING_SCAN", "manual quarantine: x")),
		statusRestrictiveness(row("QUARANTINED", "soft quarantine: x")))
	assert.Less(t, statusRestrictiveness(row("PENDING_SCAN", "scan pending: required scanner unavailable")),
		statusRestrictiveness(row("QUARANTINED", "soft quarantine: x")))
	assert.Less(t, statusRestrictiveness(row("PENDING_SCAN", "soft quarantine: x")),
		statusRestrictiveness(row("QUARANTINED", "soft quarantine: x")))
}
