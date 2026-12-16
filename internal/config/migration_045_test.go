package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func migration045Body(t *testing.T) string {
	t.Helper()
	migrations, err := readMigrations(sqliteMigrationFS, "migrations/sqlite")
	require.NoError(t, err)
	for _, m := range migrations {
		if containsMarker(m, "045_docker_blob_uploads") {
			return m
		}
	}
	t.Fatal("migration 045 body not found in embed.FS")
	return ""
}

// TestMigration045_BackfillsUploadsFromBlobRefs_Idempotent pins that blobs
// already referenced by a pushed manifest count as uploaded to that repository
// (#414), once per (repo, digest), and that a re-run changes nothing.
func TestMigration045_BackfillsUploadsFromBlobRefs_Idempotent(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC()

	res, err := db.Exec(`INSERT INTO docker_repositories (registry, name, is_internal, created_at, sync_enabled) VALUES ('', 'team/app', 1, ?, 0)`, now)
	require.NoError(t, err)
	repoID, _ := res.LastInsertId()
	for _, r := range []struct{ digest, aid string }{
		{"sha256:base", "docker:_internal_team_app:1"},
		{"sha256:base", "docker:_internal_team_app:2"},
		{"sha256:top", "docker:_internal_team_app:2"},
	} {
		_, err := db.Exec(`INSERT INTO docker_blob_refs (repo_id, blob_digest, manifest_artifact_id, created_at) VALUES (?, ?, ?, ?)`, repoID, r.digest, r.aid, now)
		require.NoError(t, err)
	}
	_, err = db.Exec(`DELETE FROM docker_blob_uploads`)
	require.NoError(t, err)

	body := migration045Body(t)
	for i := 0; i < 2; i++ {
		_, err = db.Exec(body)
		require.NoError(t, err)
		var digests []string
		require.NoError(t, db.Select(&digests, `SELECT blob_digest FROM docker_blob_uploads WHERE repo_id = ? ORDER BY blob_digest`, repoID))
		assert.Equal(t, []string{"sha256:base", "sha256:top"}, digests)
	}
}
