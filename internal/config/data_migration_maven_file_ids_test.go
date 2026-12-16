package config

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigrateMavenArtifactFileIDs_SQLite_CopiesLegacyRowsToPerFileIDs(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	runMavenFileIDMigrationTest(t, db)
}

// Runs against a real PostgreSQL when SGW_TEST_POSTGRES_DSN points at a
// scratch database.
func TestMigrateMavenArtifactFileIDs_Postgres_CopiesLegacyRowsToPerFileIDs(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	defer db.Close()
	runMavenFileIDMigrationTest(t, db)
}

func TestDataMigrations_IncludesMavenArtifactFileIDs(t *testing.T) {
	found := false
	for _, m := range dataMigrations {
		if m.name == "047_maven_artifact_file_ids" {
			found = true
		}
	}
	assert.True(t, found, "the Maven per-file ID migration must be registered")
}

func runMavenFileIDMigrationTest(t *testing.T, db *GateDB) {
	t.Helper()
	// Unique group per run: the PostgreSQL variant may share a database.
	g := fmt.Sprintf("t%d.example", time.Now().UnixNano())
	now := time.Now().UTC()
	ins := func(id, eco, name, version, url, sha, status, reason string) {
		t.Helper()
		_, err := db.Exec(db.Rebind(`INSERT INTO artifacts
			(id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			VALUES (?, ?, ?, ?, ?, ?, 10, ?, ?, '')`), id, eco, name, version, url, sha, now, now)
		require.NoError(t, err)
		var r any
		if reason != "" {
			r = reason
		}
		_, err = db.Exec(db.Rebind(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at)
			VALUES (?, ?, ?, ?)`), id, status, r, now)
		require.NoError(t, err)
	}
	hard := "manual quarantine: known bad"
	upstream := "https://repo1.maven.org/maven2/" + g + "/lib/1.0/"

	// Hard-quarantined main jar on the default index.
	ins("maven:"+g+":lib:1.0", "maven", g+":lib", "1.0", upstream+"lib-1.0.jar", "sha-jar", "QUARANTINED", hard)
	// A clean sources jar on a named index.
	ins("maven__corp:"+g+":lib:2.0", "maven__corp", g+":lib", "2.0", upstream+"lib-2.0-sources.jar", "sha-src", "CLEAN", "")
	// Unusable upstream URL: the hard quarantine lands on the main jar (fail closed).
	ins("maven:"+g+":lib:3.0", "maven", g+":lib", "3.0", "", "sha-3", "QUARANTINED", hard)
	// Typosquat placeholder and other ecosystems are left alone.
	ins("maven:"+g+":typo:*", "maven", g+":typo", "*", "", "", "QUARANTINED", "typosquat: x")
	ins("pypi:"+g+":1.0", "pypi", g, "1.0", "https://x/y.whl", "sha-py", "CLEAN", "")
	// Already migrated (a per-file row exists): untouched.
	ins("maven:"+g+":lib:4.0", "maven", g+":lib", "4.0", upstream+"lib-4.0.jar", "sha-old", "QUARANTINED", hard)
	ins("maven:"+g+":lib:4.0:lib-4.0.jar", "maven", g+":lib", "4.0", upstream+"lib-4.0.jar", "sha-new", "QUARANTINED", hard)

	ctx := context.Background()
	require.NoError(t, migrateMavenArtifactFileIDs(ctx, db.DB))
	require.NoError(t, migrateMavenArtifactFileIDs(ctx, db.DB), "idempotent")

	type row struct {
		Eco, Name, Version, SHA, Status string
		Reason                          *string
	}
	get := func(id string) (row, bool) {
		t.Helper()
		var r row
		err := db.QueryRow(db.Rebind(`SELECT a.ecosystem, a.name, a.version, a.sha256, s.status, s.quarantine_reason
			FROM artifacts a JOIN artifact_status s ON s.artifact_id = a.id WHERE a.id = ?`), id).
			Scan(&r.Eco, &r.Name, &r.Version, &r.SHA, &r.Status, &r.Reason)
		return r, err == nil
	}

	r, ok := get("maven:" + g + ":lib:1.0:lib-1.0.jar")
	require.True(t, ok, "hard-quarantined legacy jar copied to its per-file ID")
	assert.Equal(t, row{"maven", g + ":lib", "1.0", "sha-jar", "QUARANTINED", &hard}, r)

	r, ok = get("maven__corp:" + g + ":lib:2.0:lib-2.0-sources.jar")
	require.True(t, ok, "named-index sources jar copied with its filename")
	assert.Equal(t, "CLEAN", r.Status)
	assert.Equal(t, "sha-src", r.SHA)

	r, ok = get("maven:" + g + ":lib:3.0:lib-3.0.jar")
	require.True(t, ok, "unparseable upstream URL falls back to the main jar")
	assert.Equal(t, "QUARANTINED", r.Status)
	assert.Equal(t, hard, *r.Reason)

	r, ok = get("maven:" + g + ":lib:4.0:lib-4.0.jar")
	require.True(t, ok)
	assert.Equal(t, "sha-new", r.SHA, "an existing per-file row is never overwritten")

	// Legacy rows stay as history; nothing else was created.
	for _, id := range []string{"maven:" + g + ":lib:1.0", "maven__corp:" + g + ":lib:2.0", "maven:" + g + ":lib:3.0"} {
		_, ok := get(id)
		assert.True(t, ok, "legacy row %s kept", id)
	}
	var n int
	require.NoError(t, db.QueryRow(db.Rebind(`SELECT COUNT(*) FROM artifacts WHERE name LIKE ?`), g+"%").Scan(&n))
	assert.Equal(t, 10, n, "7 seeded + 3 per-file copies")

	// One QUARANTINED audit row per copy that inherited a quarantine (lib 1.0
	// and 3.0), written by the migration and not repeated on a second run.
	type auditRow struct {
		ArtifactID string `db:"artifact_id"`
		UserEmail  string `db:"user_email"`
		Reason     string `db:"reason"`
	}
	var audits []auditRow
	require.NoError(t, db.Select(&audits, db.Rebind(`SELECT artifact_id, user_email, reason FROM audit_log
		WHERE event_type = 'QUARANTINED' AND artifact_id LIKE ? ORDER BY artifact_id`), "%"+g+"%"))
	require.Len(t, audits, 2)
	assert.Equal(t, "maven:"+g+":lib:1.0:lib-1.0.jar", audits[0].ArtifactID)
	assert.Equal(t, "maven:"+g+":lib:3.0:lib-3.0.jar", audits[1].ArtifactID)
	for _, a := range audits {
		assert.Equal(t, "migration:047", a.UserEmail)
		assert.Contains(t, a.Reason, hard)
	}
}
