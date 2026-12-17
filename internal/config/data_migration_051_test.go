package config

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// Refs #415.

func m051Legacy(path, ref string) string {
	return "docker:" + model.LegacyDockerUpstreamSafeName("docker.io", path) + ":" + ref
}

func m051New(path, ref string) string {
	return "docker:" + model.DockerUpstreamSafeName("docker.io", path) + ":" + ref
}

type migration051Fixture struct {
	ns                                string
	solo, collA, collB                int64
	allowSolo, denyColl, allowColl    int64
	denyOrphan, allowOrphan, typoDeny int64
}

func seedMigration051(t *testing.T, db *GateDB) migration051Fixture {
	t.Helper()
	now := time.Now().UTC()
	exec := func(q string, args ...any) {
		_, err := db.Exec(db.Rebind(q), args...)
		require.NoError(t, err, q)
	}
	insertID := func(q string, args ...any) int64 {
		var id int64
		require.NoError(t, db.QueryRow(db.Rebind(q+" RETURNING id"), args...).Scan(&id), q)
		return id
	}
	repo := func(path string) int64 {
		return insertID(`INSERT INTO docker_repositories (registry, name, is_internal, created_at, sync_enabled) VALUES ('docker.io', ?, FALSE, ?, FALSE)`, path, now)
	}
	art := func(id, path, ref, upstream, sha string) {
		exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			VALUES (?, 'docker', ?, ?, ?, ?, 1, ?, ?, '')`, id, model.LegacyDockerUpstreamSafeName("docker.io", path), ref, upstream, sha, now, now)
	}
	status := func(id, st, reason string) {
		exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason) VALUES (?, ?, ?)`, id, st, reason)
	}
	override := func(path, version, scope, kind string, project int64) int64 {
		return insertID(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
			VALUES ('docker', ?, ?, ?, ?, ?, 'r', 'test', ?, FALSE)`, model.LegacyDockerUpstreamSafeName("docker.io", path), version, scope, kind, project, now)
	}
	history := func(path, tag, digest string) {
		exec(`INSERT INTO tag_digest_history (ecosystem, name, tag_or_version, digest, first_seen_at) VALUES ('docker', ?, ?, ?, ?)`,
			model.LegacyDockerUpstreamSafeName("docker.io", path), tag, digest, now)
	}
	ns := fmt.Sprintf("m%d", now.UnixNano())
	f := migration051Fixture{ns: ns, solo: repo(ns + "/solo"), collA: repo(ns + "_a/app"), collB: repo(ns + "/a_app")}
	project := insertID(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled) VALUES (?, '', '', ?, 'test', TRUE)`, ns, now)

	// Solo repository: a hard-quarantined tag, a clean digest pull.
	tagID := m051Legacy(ns+"/solo", "1.0")
	art(tagID, ns+"/solo", "1.0", "https://registry-1.docker.io/v2/"+ns+"/solo/manifests/1.0", "aaa")
	status(tagID, "QUARANTINED", "manual quarantine via API")
	exec(`INSERT INTO scan_results (artifact_id, scanned_at, scanner_name, scanner_version, verdict, confidence, findings_json, duration_ms) VALUES (?, ?, 'x', '1', 'CLEAN', 1, '[]', 1)`, tagID, now)
	exec(`INSERT INTO docker_manifest_meta (artifact_id, media_type, parsed_at) VALUES (?, 'application/vnd.oci.image.manifest.v1+json', ?)`, tagID, now)
	exec(`INSERT INTO audit_log (ts, event_type, artifact_id, reason) VALUES (?, 'QUARANTINED', ?, 'old')`, now, tagID)
	digestID := m051Legacy(ns+"/solo", "sha256:ddd")
	art(digestID, ns+"/solo", "sha256:ddd", "", "ddd")
	status(digestID, "CLEAN", "")
	history(ns+"/solo", "1.0", "sha256:h1")
	f.allowSolo = override(ns+"/solo", "", "package", "allow", project)

	// Colliding repositories (team_a/app vs team/a_app): a soft quarantine and
	// a clean tag, written by whichever pulled last.
	shared := m051Legacy(ns+"_a/app", "latest")
	art(shared, ns+"_a/app", "latest", "https://registry-1.docker.io/v2/"+ns+"_a/app/manifests/latest", "bbb")
	status(shared, "QUARANTINED", model.SoftReason("flagged"))
	clean := m051Legacy(ns+"_a/app", "2.0")
	art(clean, ns+"_a/app", "2.0", "", "ccc")
	status(clean, "CLEAN", "")
	history(ns+"_a/app", "latest", "sha256:h2")
	exec(`INSERT INTO artifact_project_usage (artifact_id, project_id, first_used_at, last_used_at, use_count) VALUES (?, ?, ?, ?, 3)`, shared, project, now, now)
	f.denyColl = override(ns+"_a/app", "", "package", "deny", project)
	f.allowColl = override(ns+"_a/app", "", "package", "allow", project)

	// Repository row missing: the upstream URL names it.
	orphan := m051Legacy(ns+"/orph", "1.0")
	art(orphan, ns+"/orph", "1.0", "https://registry-1.docker.io/v2/"+ns+"/orph/manifests/1.0", "eee")
	status(orphan, "QUARANTINED", "INTEGRITY VIOLATION: x")

	// Synthetic typosquat row: no repository, no upstream URL -> stays.
	typo := m051Legacy(ns+"/typo", "*")
	art(typo, ns+"/typo", "*", "", "")
	status(typo, "QUARANTINED", "typosquat")

	// Repository row missing on a non-docker.io registry: the URL's host is
	// the registry candidate.
	ghcr := "docker:" + model.LegacyDockerUpstreamSafeName("ghcr.io", ns+"/tool") + ":v1"
	exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES (?, 'docker', ?, 'v1', ?, 'fff', 1, ?, ?, '')`, ghcr, model.LegacyDockerUpstreamSafeName("ghcr.io", ns+"/tool"),
		"https://ghcr.io/v2/"+ns+"/tool/manifests/v1", now, now)
	status(ghcr, "QUARANTINED", "manual quarantine via API")

	// Overrides on legacy names no repository has.
	f.denyOrphan = override(ns+"/x_y", "", "package", "deny", project)
	f.allowOrphan = override(ns+"/z", "", "package", "allow", project)
	// A DENY on a legacy name with no candidate (unknown registry): left
	// unchanged, but audited.
	f.typoDeny = insertID(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('docker', ?, '', 'package', 'deny', ?, 'r', 'test', ?, FALSE)`, "quay_io_"+ns+"_img", project, now)
	return f
}

func runMigration051Test(t *testing.T, db *GateDB) {
	f := seedMigration051(t, db)
	ns := f.ns
	ctx := context.Background()
	require.NoError(t, migrateDockerUpstreamArtifactIDs(ctx, db.DB))

	count := func(q string, args ...any) int {
		var n int
		require.NoError(t, db.Get(&n, db.Rebind(q), args...), q)
		return n
	}
	shaOf := func(id string) string {
		var sha string
		require.NoError(t, db.Get(&sha, db.Rebind(`SELECT sha256 FROM artifacts WHERE id = ?`), id), id)
		return sha
	}
	nameOf := func(id int64) (string, bool) {
		var name string
		var revoked bool
		require.NoError(t, db.QueryRow(db.Rebind(`SELECT name, revoked FROM policy_overrides WHERE id = ?`), id).Scan(&name, &revoked))
		return name, revoked
	}

	// Solo: moved everywhere, hard quarantine kept, tag sha blanked (the
	// re-fetch is a first download), digest sha kept.
	tagID := m051New(ns+"/solo", "1.0")
	st, reason := statusOf(t, db, tagID)
	assert.Equal(t, "QUARANTINED", st)
	assert.Equal(t, "manual quarantine via API", reason)
	assert.Equal(t, "", shaOf(tagID))
	assert.Equal(t, "ddd", shaOf(m051New(ns+"/solo", "sha256:ddd")))
	assert.Equal(t, 0, count(`SELECT COUNT(*) FROM artifacts WHERE id = ?`, m051Legacy(ns+"/solo", "1.0")))
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM scan_results WHERE artifact_id = ?`, tagID))
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM docker_manifest_meta WHERE artifact_id = ?`, tagID))
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM audit_log WHERE event_type = 'QUARANTINED' AND artifact_id = ?`, m051Legacy(ns+"/solo", "1.0")), "audit_log is never rewritten")
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM tag_digest_history WHERE ecosystem = 'docker' AND name = ?`, model.DockerUpstreamSafeName("docker.io", ns+"/solo")))
	name, revoked := nameOf(f.allowSolo)
	assert.Equal(t, model.DockerUpstreamSafeName("docker.io", ns+"/solo"), name)
	assert.False(t, revoked)

	// Collision: both candidates keep the quarantine (never downgraded) and
	// get the clean row; tag shas blanked; the legacy rows stay as history.
	for _, path := range []string{ns + "_a/app", ns + "/a_app"} {
		st, reason := statusOf(t, db, m051New(path, "latest"))
		assert.Equal(t, "QUARANTINED", st, path)
		assert.Equal(t, model.SoftReason("flagged"), reason, path)
		assert.Equal(t, "", shaOf(m051New(path, "latest")), path)
		assert.Equal(t, 1, count(`SELECT COUNT(*) FROM artifact_project_usage WHERE artifact_id = ? AND use_count = 3`, m051New(path, "latest")),
			"projects see their usage under every candidate id (%s)", path)
		st, _ = statusOf(t, db, m051New(path, "2.0"))
		assert.Equal(t, "CLEAN", st, path)
		assert.Equal(t, 1, count(`SELECT COUNT(*) FROM tag_digest_history WHERE ecosystem = 'docker' AND name = ?`, model.DockerUpstreamSafeName("docker.io", path)), path)
		assert.Equal(t, 1, count(`SELECT COUNT(*) FROM policy_overrides WHERE name = ? AND kind = 'deny' AND revoked = FALSE`, model.DockerUpstreamSafeName("docker.io", path)), path)
		assert.Equal(t, 0, count(`SELECT COUNT(*) FROM policy_overrides WHERE name = ? AND kind = 'allow' AND revoked = FALSE`, model.DockerUpstreamSafeName("docker.io", path)), path)
	}
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM artifacts WHERE id = ?`, m051Legacy(ns+"_a/app", "latest")))
	_, revoked = nameOf(f.allowColl)
	assert.True(t, revoked, "an ALLOW on a colliding name has no single owner")

	// Missing repository row: resolved from the upstream URL, hard quarantine kept.
	st, reason = statusOf(t, db, m051New(ns+"/orph", "1.0"))
	assert.Equal(t, "QUARANTINED", st)
	assert.Equal(t, "INTEGRITY VIOLATION: x", reason)

	// Non-docker.io registry without a repository row: resolved from the URL host.
	st, reason = statusOf(t, db, "docker:"+model.DockerUpstreamSafeName("ghcr.io", ns+"/tool")+":v1")
	assert.Equal(t, "QUARANTINED", st)
	assert.Equal(t, "manual quarantine via API", reason)

	// Unmappable DENY: still there, audited for the admin.
	name, revoked = nameOf(f.typoDeny)
	assert.Equal(t, "quay_io_"+ns+"_img", name)
	assert.False(t, revoked)
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM audit_log WHERE user_email = 'migration:051' AND event_type = ? AND reason LIKE ?`,
		string(model.EventArtifactIDMigrated), "%quay_io_"+ns+"_img%no longer applies%"))

	// Unresolvable synthetic row stays.
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM artifacts WHERE id = ?`, m051Legacy(ns+"/typo", "*")))

	// Orphan DENY: copied to every repository its legacy name can stand for.
	for _, path := range []string{ns + "/x_y", ns + "/x/y", ns + "_x/y"} {
		assert.Equal(t, 1, count(`SELECT COUNT(*) FROM policy_overrides WHERE name = ? AND kind = 'deny' AND revoked = FALSE`, model.DockerUpstreamSafeName("docker.io", path)), path)
	}
	_, revoked = nameOf(f.allowOrphan)
	assert.True(t, revoked, "an orphan ALLOW is revoked")

	// Audit rows (INSERT only, migration:051): artifact ids: solo 2, collision
	// 2x2, orphan 1, ghcr orphan 1 = 8, plus the unmappable DENY 1 = 9; overrides: renamed solo ALLOW + colliding DENY +
	// orphan DENY = 3, created DENY copies 1 + 2 = 3, revoked 2.
	auditQ := `SELECT COUNT(*) FROM audit_log WHERE event_type = ? AND user_email = 'migration:051' AND reason LIKE ?`
	want := map[model.EventType]int{
		model.EventArtifactIDMigrated: 9,
		model.EventOverrideRenamed:    3,
		model.EventOverrideCreated:    3,
		model.EventOverrideRevoked:    2,
	}
	for ev, n := range want {
		assert.Equal(t, n, count(auditQ, string(ev), "%"+ns+"%"), ev)
	}

	// Idempotent.
	require.NoError(t, migrateDockerUpstreamArtifactIDs(ctx, db.DB))
	for ev, n := range want {
		assert.Equal(t, n, count(auditQ, string(ev), "%"+ns+"%"), "re-run: %s", ev)
	}
	assert.Equal(t, 1, count(`SELECT COUNT(*) FROM tag_digest_history WHERE ecosystem = 'docker' AND name = ?`, model.DockerUpstreamSafeName("docker.io", ns+"/a_app")))
}

func TestMigrateDockerUpstreamArtifactIDs_SQLite_RewritesAndKeepsQuarantines(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	runMigration051Test(t, db)
}

func TestMigrateDockerUpstreamArtifactIDs_Postgres_RewritesAndKeepsQuarantines(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	defer db.Close()
	runMigration051Test(t, db)
}

func TestDataMigrations_DockerUpstreamArtifactIDs_RunsLastAfter050(t *testing.T) {
	assert.Equal(t, "051_docker_upstream_artifact_ids", dataMigrations[len(dataMigrations)-1].name)
	assert.Equal(t, "050_docker_internal_artifact_ids", dataMigrations[len(dataMigrations)-2].name)
}

func TestM051Candidates_LegacyName_EnumeratesValidPaths(t *testing.T) {
	regs := map[string]bool{"docker.io": true, "ghcr.io": true}
	got, ok := m051Candidates("docker_io_team_a_app", regs)
	require.True(t, ok)
	var paths []string
	for _, r := range got {
		assert.Equal(t, "docker.io", r.Registry)
		assert.Equal(t, model.DockerUpstreamSafeName(r.Registry, r.Name), r.Safe)
		paths = append(paths, r.Name)
	}
	assert.ElementsMatch(t, []string{"team/a/app", "team/a_app", "team_a/app"}, paths)

	got, ok = m051Candidates("ghcr_io_org", regs)
	require.True(t, ok)
	require.Len(t, got, 1)
	assert.Equal(t, "org", got[0].Name)

	_, ok = m051Candidates("docker_io_a_b_c_d_e_f_g_h_i_j", regs)
	assert.False(t, ok, "too many underscores to enumerate")

	got, ok = m051Candidates("quay_io_x_y", regs)
	assert.True(t, ok)
	assert.Empty(t, got, "unknown registry")
}

func TestM051RepoFromUpstream_ManifestURL_ReturnsRepository(t *testing.T) {
	regs := map[string]bool{"docker.io": true, "ghcr.io": true}
	reg, path, ok := m051RepoFromUpstream("docker_io_library_nginx", "https://registry-1.docker.io/v2/library/nginx/manifests/latest", regs)
	require.True(t, ok)
	assert.Equal(t, "docker.io", reg)
	assert.Equal(t, "library/nginx", path)

	_, _, ok = m051RepoFromUpstream("docker_io_library_nginx", "https://registry-1.docker.io/v2/library/redis/manifests/latest", regs)
	assert.False(t, ok, "the URL names another repository")
	_, _, ok = m051RepoFromUpstream("docker_io_x", "", regs)
	assert.False(t, ok)

	// Unknown registry: the URL host is a candidate; Docker Hub hosts map to docker.io.
	reg, path, ok = m051RepoFromUpstream("quay_io_org_img", "https://quay.io/v2/org/img/manifests/1", regs)
	require.True(t, ok)
	assert.Equal(t, "quay.io", reg)
	assert.Equal(t, "org/img", path)
	reg, _, ok = m051RepoFromUpstream("docker_io_library_nginx", "https://registry-1.docker.io/v2/library/nginx/manifests/1", map[string]bool{})
	require.True(t, ok)
	assert.Equal(t, "docker.io", reg)
}
