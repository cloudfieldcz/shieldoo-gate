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

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// Refs #414 (round 1, important 2).

type migration050Fixture struct {
	ns                 string // per-run namespace, so the PG test can re-run on one database
	solo, collA, collB int64  // repo ids
	projectID          int64
	overrideSolo       int64
	overrideColl       int64
	allowAmbiguous     int64 // package-scoped ALLOW on the colliding name: both repos tagged
	allowVersion       int64 // ALLOW on tag 1.0 of the colliding name: only collA has it
	qonly              int64 // repo whose only trace is an untagged quarantined artifact
}

func m050Legacy(name, ref string) string {
	return "docker:" + model.LegacyDockerInternalSafeName(name) + ":" + ref
}

func m050New(name, ref string) string {
	return "docker:" + model.DockerInternalSafeName(name) + ":" + ref
}

func seedMigration050(t *testing.T, db *GateDB) migration050Fixture {
	t.Helper()
	now := time.Now().UTC()
	exec := func(q string, args ...any) sql.Result {
		res, err := db.Exec(db.Rebind(q), args...)
		require.NoError(t, err, q)
		return res
	}
	insertID := func(q string, args ...any) int64 {
		var id int64
		require.NoError(t, db.QueryRow(db.Rebind(q+" RETURNING id"), args...).Scan(&id), q)
		return id
	}
	repo := func(name string) int64 {
		return insertID(`INSERT INTO docker_repositories (registry, name, is_internal, created_at, sync_enabled) VALUES ('', ?, TRUE, ?, FALSE)`, name, now)
	}
	art := func(id, name, version string) {
		exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			VALUES (?, 'docker', ?, ?, '', 'abc', 1, ?, ?, '')`, id, name, version, now, now)
	}
	status := func(id, st, reason string) {
		exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason) VALUES (?, ?, ?)`, id, st, reason)
	}
	ns := fmt.Sprintf("m%d", now.UnixNano())
	f := migration050Fixture{
		ns:    ns,
		solo:  repo(ns + "/solo"),
		collA: repo(ns + "_a/app"),
		collB: repo(ns + "/a_app"),
	}
	f.projectID = insertID(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled) VALUES (?, '', '', ?, 'test', TRUE)`, ns, now)

	// Solo repo: plain rename of a hard-quarantined manifest + its tag, refs, scan result.
	solo := m050Legacy(ns+"/solo", "1.0")
	art(solo, model.LegacyDockerInternalSafeName(ns+"/solo"), "1.0")
	status(solo, "QUARANTINED", "manual quarantine via API")
	exec(`INSERT INTO docker_tags (repo_id, tag, manifest_digest, artifact_id, created_at, updated_at) VALUES (?, '1.0', 'sha256:s', ?, ?, ?)`, f.solo, solo, now, now)
	exec(`INSERT INTO docker_blob_refs (repo_id, blob_digest, manifest_artifact_id, created_at) VALUES (?, 'sha256:sl', ?, ?)`, f.solo, solo, now)
	exec(`INSERT INTO scan_results (artifact_id, scanned_at, scanner_name, scanner_version, verdict, confidence, findings_json, duration_ms) VALUES (?, ?, 'x', '1', 'CLEAN', 1, '[]', 1)`, solo, now)
	exec(`INSERT INTO audit_log (ts, event_type, artifact_id, reason) VALUES (?, 'QUARANTINED', ?, 'old')`, now, solo)

	// Colliding repos, tag 1.0 owned by collA only (unambiguous by tags).
	owned := m050Legacy(ns+"_a/app", "1.0")
	art(owned, model.LegacyDockerInternalSafeName(ns+"_a/app"), "1.0")
	status(owned, "CLEAN", "")
	exec(`INSERT INTO docker_tags (repo_id, tag, manifest_digest, artifact_id, created_at, updated_at) VALUES (?, '1.0', 'sha256:o', ?, ?, ?)`, f.collA, owned, now, now)

	// Colliding repos, tag 2.0 tagged in both (ambiguous), soft quarantined.
	shared := m050Legacy(ns+"_a/app", "2.0")
	art(shared, model.LegacyDockerInternalSafeName(ns+"_a/app"), "2.0")
	status(shared, "QUARANTINED", model.SoftReason("flagged"))
	exec(`INSERT INTO docker_tags (repo_id, tag, manifest_digest, artifact_id, created_at, updated_at) VALUES (?, '2.0', 'sha256:a', ?, ?, ?)`, f.collA, shared, now, now)
	exec(`INSERT INTO docker_tags (repo_id, tag, manifest_digest, artifact_id, created_at, updated_at) VALUES (?, '2.0', 'sha256:b', ?, ?, ?)`, f.collB, shared, now, now)
	exec(`INSERT INTO docker_blob_refs (repo_id, blob_digest, manifest_artifact_id, created_at) VALUES (?, 'sha256:bl', ?, ?)`, f.collB, shared, now)

	// Colliding repos, untagged quarantined push (no owner known): both blocked.
	untagged := m050Legacy(ns+"_a/app", "3.0")
	art(untagged, model.LegacyDockerInternalSafeName(ns+"_a/app"), "3.0")
	status(untagged, "QUARANTINED", model.SoftReason("flagged"))

	f.overrideSolo = insertID(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('docker', ?, '', 'package', 'allow', ?, 'r', 'test', ?, FALSE)`, model.LegacyDockerInternalSafeName(ns+"/solo"), f.projectID, now)
	// A phantom row (no content) colliding with solo: deleted, so solo stays the sole owner.
	repo(ns + "_solo")
	// A repo whose only trace is a quarantined, untagged push: kept, quarantine follows it.
	f.qonly = repo(ns + "/qonly")
	qonly := m050Legacy(ns+"/qonly", "1.0")
	art(qonly, model.LegacyDockerInternalSafeName(ns+"/qonly"), "1.0")
	status(qonly, "QUARANTINED", "manual quarantine via API")

	f.allowAmbiguous = insertID(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('docker', ?, '', 'package', 'allow', ?, 'r', 'test', ?, FALSE)`, model.LegacyDockerInternalSafeName(ns+"_a/app"), f.projectID, now)
	f.allowVersion = insertID(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('docker', ?, '1.0', 'version', 'allow', ?, 'r', 'test', ?, FALSE)`, model.LegacyDockerInternalSafeName(ns+"_a/app"), f.projectID, now)
	f.overrideColl = insertID(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('docker', ?, '', 'package', 'deny', ?, 'r', 'test', ?, FALSE)`, model.LegacyDockerInternalSafeName(ns+"_a/app"), f.projectID, now)
	return f
}

func statusOf(t *testing.T, db *GateDB, id string) (string, string) {
	t.Helper()
	var st, reason string
	require.NoError(t, db.QueryRow(db.Rebind(`SELECT status, COALESCE(quarantine_reason, '') FROM artifact_status WHERE artifact_id = ?`), id).Scan(&st, &reason), id)
	return st, reason
}

func runMigration050Test(t *testing.T, db *GateDB) {
	f := seedMigration050(t, db)
	ns := f.ns
	ctx := context.Background()
	require.NoError(t, migrateDockerInternalArtifactIDs(ctx, db.DB))

	count := func(q string, args ...any) int {
		var n int
		require.NoError(t, db.Get(&n, db.Rebind(q), args...), q)
		return n
	}

	// Solo: renamed everywhere, hard quarantine kept, legacy row gone, audit_log history untouched.
	solo := m050New(ns+"/solo", "1.0")
	st, reason := statusOf(t, db, solo)
	assert.Equal(t, "QUARANTINED", st)
	assert.Equal(t, "manual quarantine via API", reason)
	assert.Equal(t, 0, count(`SELECT COUNT(*) FROM artifacts WHERE id = ?`, m050Legacy(ns+"/solo", "1.0")))
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM docker_tags WHERE artifact_id = ?`, solo))
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM docker_blob_refs WHERE manifest_artifact_id = ?`, solo))
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM scan_results WHERE artifact_id = ?`, solo))
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM audit_log WHERE event_type = 'QUARANTINED' AND artifact_id = ?`, m050Legacy(ns+"/solo", "1.0")), "audit_log is never rewritten")
	var name string
	require.NoError(t, db.Get(&name, db.Rebind(`SELECT name FROM artifacts WHERE id = ?`), solo))
	assert.Equal(t, model.DockerInternalSafeName(ns+"/solo"), name)

	// Owned by tags: goes to collA only.
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM docker_tags WHERE repo_id = ? AND artifact_id = ?`, f.collA, m050New(ns+"_a/app", "1.0")))
	assert.Equal(t, 0, count(`SELECT COUNT(*) FROM artifacts WHERE id = ?`, m050New(ns+"/a_app", "1.0")))

	// Ambiguous (tagged in both / untagged): both repos keep the quarantine.
	for _, id := range []string{m050New(ns+"_a/app", "2.0"), m050New(ns+"/a_app", "2.0"), m050New(ns+"_a/app", "3.0"), m050New(ns+"/a_app", "3.0")} {
		st, reason := statusOf(t, db, id)
		assert.Equal(t, "QUARANTINED", st, id)
		assert.Equal(t, model.SoftReason("flagged"), reason, id)
	}
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM docker_tags WHERE repo_id = ? AND artifact_id = ?`, f.collB, m050New(ns+"/a_app", "2.0")))
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM docker_blob_refs WHERE repo_id = ? AND manifest_artifact_id = ?`, f.collB, m050New(ns+"/a_app", "2.0")))

	// Overrides follow the new names; the colliding one applies to both repos.
	require.NoError(t, db.Get(&name, db.Rebind(`SELECT name FROM policy_overrides WHERE id = ?`), f.overrideSolo))
	assert.Equal(t, model.DockerInternalSafeName(ns+"/solo"), name)
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM policy_overrides WHERE name = ? AND kind = 'deny' AND revoked = FALSE`, model.DockerInternalSafeName(ns+"_a/app")))
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM policy_overrides WHERE name = ? AND kind = 'deny' AND revoked = FALSE`, model.DockerInternalSafeName(ns+"/a_app")))

	// ALLOW is not copied to every colliding repo: the ambiguous one is
	// revoked, the version-scoped one goes to the only repo with that tag.
	var revoked bool
	require.NoError(t, db.Get(&revoked, db.Rebind(`SELECT revoked FROM policy_overrides WHERE id = ?`), f.allowAmbiguous))
	assert.True(t, revoked, "ambiguous ALLOW revoked")
	assert.Equal(t, 0, count(`SELECT COUNT(*) FROM policy_overrides WHERE kind = 'allow' AND revoked = FALSE AND name = ?`, model.DockerInternalSafeName(ns+"/a_app")))
	require.NoError(t, db.Get(&name, db.Rebind(`SELECT name FROM policy_overrides WHERE id = ?`), f.allowVersion))
	assert.Equal(t, model.DockerInternalSafeName(ns+"_a/app"), name)

	// Phantom row deleted; the quarantine-only repo kept with its quarantine.
	assert.Equal(t, 0, count(`SELECT COUNT(*) FROM docker_repositories WHERE registry = '' AND name = ?`, ns+"_solo"))
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM docker_repositories WHERE id = ?`, f.qonly))
	st, reason = statusOf(t, db, m050New(ns+"/qonly", "1.0"))
	assert.Equal(t, "QUARANTINED", st)
	assert.Equal(t, "manual quarantine via API", reason)

	// Audit rows: one per rewritten artifact id (7) and deleted phantom (1);
	// overrides: renamed solo ALLOW, colliding DENY, version ALLOW; one DENY
	// copy; one revoked ALLOW.
	auditQ := `SELECT COUNT(*) FROM audit_log WHERE event_type = ? AND user_email = 'migration:050' AND reason LIKE ?`
	want := map[model.EventType]int{
		model.EventArtifactIDMigrated: 8,
		model.EventOverrideRenamed:    3,
		model.EventOverrideCreated:    1,
		model.EventOverrideRevoked:    1,
	}
	for ev, n := range want {
		assert.Equal(t, n, count(auditQ, string(ev), "%"+ns+"%"), ev)
	}

	// Idempotent.
	require.NoError(t, migrateDockerInternalArtifactIDs(ctx, db.DB))
	for ev, n := range want {
		assert.Equal(t, n, count(auditQ, string(ev), "%"+ns+"%"), "re-run: %s", ev)
	}
}

func TestMigrateDockerInternalArtifactIDs_SQLite_RewritesAndKeepsQuarantines(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	runMigration050Test(t, db)
}

func TestMigrateDockerInternalArtifactIDs_Postgres_RewritesAndKeepsQuarantines(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	defer db.Close()
	runMigration050Test(t, db)
}

func TestDataMigrations_IncludesDockerInternalArtifactIDs(t *testing.T) {
	pos := map[string]int{}
	for i, m := range dataMigrations {
		pos[m.name] = i
	}
	require.Contains(t, pos, "050_docker_internal_artifact_ids")
	assert.Greater(t, pos["050_docker_internal_artifact_ids"], pos["049_nuget_canonical_artifact_ids"])
}
