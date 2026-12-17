package docker_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/docker"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

func newBlobRefsTestDB(t *testing.T) *config.GateDB {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}

// mustQuarantine inserts the manifest artifact (artifact_status FKs to artifacts)
// and a QUARANTINED status row for it.
func mustQuarantine(t *testing.T, db *config.GateDB, artifactID string) {
	t.Helper()
	now := time.Now().UTC()
	_, err := db.Exec(
		`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		 VALUES (?, 'docker', 'internal/app', '1.0', '', '', 0, ?, ?, '')`,
		artifactID, now, now,
	)
	require.NoError(t, err)
	_, err = db.Exec(
		`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at, rescan_due_at)
		 VALUES (?, ?, ?, ?, ?)`,
		artifactID, string(model.StatusQuarantined), "malware", now, now.Add(168*time.Hour),
	)
	require.NoError(t, err)
}

func TestBlobRefs_RecordAndCheck(t *testing.T) {
	db := newBlobRefsTestDB(t)
	repo, err := docker.EnsureRepository(db, "", "internal/app", true)
	require.NoError(t, err)
	repoID := repo.ID

	refs := []string{"sha256:layer1", "sha256:layer2", "sha256:manifestdig"}
	if err := docker.RecordBlobRefs(db, repoID, "docker:internal_app:1.0", refs); err != nil {
		t.Fatalf("RecordBlobRefs: %v", err)
	}
	// Idempotent re-record.
	if err := docker.RecordBlobRefs(db, repoID, "docker:internal_app:1.0", refs); err != nil {
		t.Fatalf("RecordBlobRefs (re-run): %v", err)
	}

	// Clean manifest → layer servable.
	ok, err := docker.BlobServable(context.Background(), db, nil, repoID, "sha256:layer1")
	if err != nil || !ok {
		t.Fatalf("BlobServable clean = %v, %v; want true", ok, err)
	}
	// Unknown blob → not servable.
	ok, _ = docker.BlobServable(context.Background(), db, nil, repoID, "sha256:nope")
	if ok {
		t.Fatal("unknown blob must not be servable")
	}
	// Quarantine the manifest → its layers no longer servable.
	mustQuarantine(t, db, "docker:internal_app:1.0")
	ok, _ = docker.BlobServable(context.Background(), db, nil, repoID, "sha256:layer1")
	if ok {
		t.Fatal("layer of quarantined manifest must not be servable")
	}
}

func TestRecordBlobRefs_SecondCall_ReplacesPreviousSet(t *testing.T) {
	db := newBlobRefsTestDB(t)
	repo, err := docker.EnsureRepository(db, "", "internal/app", true)
	require.NoError(t, err)
	require.NoError(t, docker.RecordBlobRefs(db, repo.ID, "docker:internal_app:1.0", []string{"sha256:old", "sha256:shared"}))
	require.NoError(t, docker.RecordBlobRefs(db, repo.ID, "docker:internal_app:1.0", []string{"sha256:new", "sha256:shared"}))

	var got []string
	require.NoError(t, db.Select(&got, `SELECT blob_digest FROM docker_blob_refs WHERE repo_id = ? ORDER BY blob_digest`, repo.ID))
	require.Equal(t, []string{"sha256:new", "sha256:shared"}, got)
}

func TestMissingRepoBlobs_UploadedToOtherRepo_ReportedMissing(t *testing.T) {
	db := newBlobRefsTestDB(t)
	ctx := context.Background()
	a, err := docker.EnsureRepository(db, "", "team/a", true)
	require.NoError(t, err)
	b, err := docker.EnsureRepository(db, "", "team/b", true)
	require.NoError(t, err)
	require.NoError(t, docker.RecordBlobUpload(ctx, db, a.ID, "sha256:l1"))
	require.NoError(t, docker.RecordBlobUpload(ctx, db, a.ID, "sha256:l1"), "idempotent")

	missing, err := docker.MissingRepoBlobs(ctx, db, a.ID, []string{"sha256:l1", "sha256:l2"})
	require.NoError(t, err)
	require.Equal(t, []string{"sha256:l2"}, missing)
	missing, err = docker.MissingRepoBlobs(ctx, db, b.ID, []string{"sha256:l1"})
	require.NoError(t, err)
	require.Equal(t, []string{"sha256:l1"}, missing)
}

// TestBlobUploadsAndRefs_Postgres_ScopedAndReplaced runs the #414 helpers
// against a real PostgreSQL when SGW_TEST_POSTGRES_DSN points at a scratch
// database (migration 045 + ON CONFLICT on the new unique index).
func TestBlobUploadsAndRefs_Postgres_ScopedAndReplaced(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := config.InitDB(config.DatabaseConfig{Backend: "postgres", Postgres: config.PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	name := "fb7/pg-" + time.Now().UTC().Format("150405.000000")
	repo, err := docker.EnsureRepository(db, "", name, true)
	require.NoError(t, err)

	require.NoError(t, docker.RecordBlobUpload(ctx, db, repo.ID, "sha256:l1"))
	require.NoError(t, docker.RecordBlobUpload(ctx, db, repo.ID, "sha256:l1"))
	missing, err := docker.MissingRepoBlobs(ctx, db, repo.ID, []string{"sha256:l1", "sha256:l2"})
	require.NoError(t, err)
	require.Equal(t, []string{"sha256:l2"}, missing)

	aid := "docker:" + docker.MakeSafeName("", name) + ":1"
	require.NoError(t, docker.RecordBlobRefs(db, repo.ID, aid, []string{"sha256:l1", "sha256:old"}))
	require.NoError(t, docker.RecordBlobRefs(db, repo.ID, aid, []string{"sha256:l1"}))
	var got []string
	require.NoError(t, db.Select(&got, db.Rebind(`SELECT blob_digest FROM docker_blob_refs WHERE repo_id = ?`), repo.ID))
	require.Equal(t, []string{"sha256:l1"}, got)
}

func TestMissingRepoBlobs_ManyDigests_BatchedAndOrdered(t *testing.T) {
	db := newBlobRefsTestDB(t)
	ctx := context.Background()
	repo, err := docker.EnsureRepository(db, "", "team/many", true)
	require.NoError(t, err)
	var all, want []string
	for i := 0; i < 250; i++ {
		d := fmt.Sprintf("sha256:%064x", i)
		all = append(all, d)
		if i%3 == 0 {
			require.NoError(t, docker.RecordBlobUpload(ctx, db, repo.ID, d))
		} else {
			want = append(want, d)
		}
	}
	all = append(all, all[1]) // duplicates are reported once
	missing, err := docker.MissingRepoBlobs(ctx, db, repo.ID, all)
	require.NoError(t, err)
	require.Equal(t, want, missing)

	_, err = docker.MissingRepoBlobs(ctx, db, repo.ID, make([]string, docker.MaxManifestBlobRefs+1))
	require.ErrorIs(t, err, docker.ErrTooManyBlobRefs)
}
