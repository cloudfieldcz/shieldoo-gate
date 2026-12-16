package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// migration044Body returns the SQLite body of migration 044.
func migration044Body(t *testing.T) string {
	t.Helper()
	migrations, err := readMigrations(sqliteMigrationFS, "migrations/sqlite")
	require.NoError(t, err)
	for _, m := range migrations {
		if containsMarker(m, "044_mark_soft_quarantines") {
			return m
		}
	}
	t.Fatal("migration 044 body not found in embed.FS")
	return ""
}

// TestMigration044_MarksLegacySoftQuarantines verifies that legacy scanner,
// license and typosquat quarantines get the soft marker (ADR-023), and that
// hard, already-marked and non-quarantined rows stay unchanged.
func TestMigration044_MarksLegacySoftQuarantines(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC()

	type row struct {
		id, status string
		reason     *string
		scanner    string // scanner_name of a MALICIOUS scan result, if any
	}
	s := func(v string) *string { return &v }
	rows := []row{
		{"scan", "QUARANTINED", s("verdict MALICIOUS meets block threshold"), "guarddog"},
		{"ai", "QUARANTINED", s("strict mode: verdict SUSPICIOUS (effective severity HIGH)"), ""},
		{"typo", "QUARANTINED", s("typosquat: similar to requests"), ""},
		{"lic-reeval", "QUARANTINED", s("license policy: license \"GPL-3.0-only\" blocked by global policy"), ""},
		{"lic-scan", "QUARANTINED", s("license \"GPL-3.0-only\" blocked by global policy"), ""},
		{"lic-unknown", "QUARANTINED", s("unknown license \"Foo\" blocked by global unknown_action=block"), ""},
		{"lic-malicious", "QUARANTINED", s("license \"GPL-3.0-only\" blocked by global policy"), "guarddog"},
		{"feed", "QUARANTINED", s("verdict MALICIOUS meets block threshold"), "builtin-threat-feed"},
		{"hash", "QUARANTINED", s("verdict MALICIOUS meets block threshold"), "hash-verifier"},
		{"integrity", "QUARANTINED", s("INTEGRITY VIOLATION: cached file SHA256 mismatch"), ""},
		{"mutable", "QUARANTINED", s("tag mutability detected: upstream digest changed"), ""},
		{"sandbox", "QUARANTINED", s("sandbox behavioral analysis: wrote to ~/.ssh"), ""},
		{"manual", "QUARANTINED", s("manual quarantine via API"), ""},
		{"feed-new", "QUARANTINED", s("threat feed: verdict MALICIOUS meets block threshold"), ""},
		{"null", "QUARANTINED", nil, ""},
		{"empty", "QUARANTINED", s(""), ""},
		{"marked", "QUARANTINED", s("soft quarantine: verdict MALICIOUS meets block threshold"), ""},
		{"clean", "CLEAN", s("verdict MALICIOUS meets block threshold"), ""},
	}
	for _, r := range rows {
		_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			VALUES (?, 'pypi', ?, '1.0', '', '', 0, ?, ?, '')`, r.id, r.id, now, now)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason) VALUES (?, ?, ?)`, r.id, r.status, r.reason)
		require.NoError(t, err)
		if r.scanner != "" {
			_, err = db.Exec(`INSERT INTO scan_results (artifact_id, scanned_at, scanner_name, scanner_version, verdict, confidence, findings_json, duration_ms)
				VALUES (?, ?, ?, '1', 'MALICIOUS', 1, '[]', 1)`, r.id, now, r.scanner)
			require.NoError(t, err)
		}
	}

	body := migration044Body(t)
	_, err = db.Exec(body)
	require.NoError(t, err)

	want := map[string]*string{
		"scan":          s("soft quarantine: verdict MALICIOUS meets block threshold"),
		"ai":            s("soft quarantine: strict mode: verdict SUSPICIOUS (effective severity HIGH)"),
		"typo":          s("soft quarantine: typosquat: similar to requests"),
		"lic-reeval":    s("soft quarantine: license policy: license \"GPL-3.0-only\" blocked by global policy"),
		"lic-scan":      s("soft quarantine: license policy: license \"GPL-3.0-only\" blocked by global policy"),
		"lic-unknown":   s("soft quarantine: license policy: unknown license \"Foo\" blocked by global unknown_action=block"),
		"lic-malicious": s("soft quarantine: license \"GPL-3.0-only\" blocked by global policy"),
		"feed":          s("verdict MALICIOUS meets block threshold"),
		"hash":          s("verdict MALICIOUS meets block threshold"),
		"integrity":     s("INTEGRITY VIOLATION: cached file SHA256 mismatch"),
		"mutable":       s("tag mutability detected: upstream digest changed"),
		"sandbox":       s("sandbox behavioral analysis: wrote to ~/.ssh"),
		"manual":        s("manual quarantine via API"),
		"feed-new":      s("threat feed: verdict MALICIOUS meets block threshold"),
		"null":          nil,
		"empty":         s(""),
		"marked":        s("soft quarantine: verdict MALICIOUS meets block threshold"),
		"clean":         s("verdict MALICIOUS meets block threshold"),
	}
	check := func() {
		for id, w := range want {
			var got *string
			require.NoError(t, db.QueryRow(`SELECT quarantine_reason FROM artifact_status WHERE artifact_id = ?`, id).Scan(&got))
			if w == nil {
				assert.Nil(t, got, id)
				continue
			}
			require.NotNil(t, got, id)
			assert.Equal(t, *w, *got, id)
		}
	}
	check()

	// Idempotency: a re-run changes nothing.
	_, err = db.Exec(body)
	require.NoError(t, err)
	check()
}

// TestMigration044_PostgresBodyMatchesSQLite pins that both dialects carry
// the same statements, since CI runs the SQLite body only.
func TestMigration044_PostgresBodyMatchesSQLite(t *testing.T) {
	pg, err := readMigrations(postgresMigrationFS, "migrations/postgres")
	require.NoError(t, err)
	var pgBody string
	for _, m := range pg {
		if containsMarker(m, "044_mark_soft_quarantines") {
			pgBody = m
		}
	}
	require.NotEmpty(t, pgBody)
	assert.Equal(t, migration044Body(t), pgBody)
}

// TestMigration044_StaleReasonAfterManualQuarantine_StaysHard covers a
// manual quarantine whose artifact_status row still carries a stale scanner
// reason (main left the previous reason on ON CONFLICT and wrote the manual
// reason only to audit_log). When the latest QUARANTINED audit event is the
// manual one, the row stays hard. When a later quarantine event follows the
// manual one, the current reason belongs to that later event and is marked
// as usual.
func TestMigration044_StaleReasonAfterManualQuarantine_StaysHard(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC()

	cases := []struct {
		id, reason string
		events     []string // QUARANTINED audit reasons, oldest first
		want       string
	}{
		{"manual-stale-scan", "verdict MALICIOUS meets block threshold",
			[]string{"verdict MALICIOUS meets block threshold", "manual quarantine via API"},
			"verdict MALICIOUS meets block threshold"},
		{"manual-stale-license", "license policy: license \"GPL-3.0-only\" blocked by global policy",
			[]string{"license policy: x", "manual quarantine via API"},
			"license policy: license \"GPL-3.0-only\" blocked by global policy"},
		{"manual-stale-license-scan", "license \"GPL-3.0-only\" blocked by global policy",
			[]string{"manual quarantine via API"},
			"license \"GPL-3.0-only\" blocked by global policy"},
		{"manual-then-scan", "verdict MALICIOUS meets block threshold",
			[]string{"manual quarantine via API", "verdict MALICIOUS meets block threshold"},
			"soft quarantine: verdict MALICIOUS meets block threshold"},
	}
	for _, c := range cases {
		_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			VALUES (?, 'pypi', ?, '1.0', '', '', 0, ?, ?, '')`, c.id, c.id, now, now)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES (?, 'QUARANTINED', ?, ?)`, c.id, c.reason, now)
		require.NoError(t, err)
		for _, e := range c.events {
			_, err = db.Exec(`INSERT INTO audit_log (ts, event_type, artifact_id, reason) VALUES (?, 'QUARANTINED', ?, ?)`, now, c.id, e)
			require.NoError(t, err)
		}
		// Unrelated later events must not mask the manual quarantine.
		_, err = db.Exec(`INSERT INTO audit_log (ts, event_type, artifact_id, reason) VALUES (?, 'RESCAN_QUEUED', ?, 'manual rescan via API')`, now, c.id)
		require.NoError(t, err)
	}

	_, err = db.Exec(migration044Body(t))
	require.NoError(t, err)

	for _, c := range cases {
		var got string
		require.NoError(t, db.QueryRow(`SELECT quarantine_reason FROM artifact_status WHERE artifact_id = ?`, c.id).Scan(&got))
		assert.Equal(t, c.want, got, c.id)
	}
}
