package config

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// overrideNameFixture seeds legacy policy_overrides rows whose names predate
// normalisation on every write path, and returns their ids by label.
func overrideNameFixture(t *testing.T, db *GateDB) (projectID int64, ids map[string]int64) {
	t.Helper()
	useLegacyUniqueActiveIndex(t, db)
	now := time.Now().UTC()
	require.NoError(t, db.QueryRowx(db.Rebind(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
		VALUES (?, '', '', ?, 'test', TRUE) RETURNING id`), "mig025-"+now.Format("150405.000000000"), now).Scan(&projectID))

	expiry := now.Add(24 * time.Hour)
	ins := func(eco, name, version, scope, kind string, revoked bool, expires *time.Time, createdAt time.Time) int64 {
		var id int64
		require.NoError(t, db.QueryRowx(db.Rebind(`INSERT INTO policy_overrides
			(ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, expires_at, revoked)
			VALUES (?, ?, ?, ?, ?, ?, 'legacy', 'test', ?, ?, ?) RETURNING id`),
			eco, name, version, scope, projectID, kind, createdAt, expires, revoked).Scan(&id))
		return id
	}
	ids = map[string]int64{
		// PyPI: non-canonical alone → renamed.
		"pyyaml": ins("pypi", "PyYAML", "", "package", "allow", false, nil, now),
		// PyPI collision: expiring Foo_Bar vs permanent foo-bar → keep foo-bar.
		"foo_bar_expiring":  ins("pypi", "Foo_Bar", "", "package", "allow", false, &expiry, now),
		"foo_bar_permanent": ins("pypi", "foo-bar", "", "package", "allow", false, nil, now.Add(-time.Hour)),
		// Same name, different kind: no collision, both stay active.
		"foo_bar_deny": ins("pypi", "Foo.Bar", "", "package", "deny", false, nil, now),
		// Extra index ecosystems follow the base rules.
		"corp_pypi":  ins("pypi__corp", "Corp_Tool", "", "package", "deny", false, nil, now),
		"corp_nuget": ins("nuget__corp", "Corp.Lib", "", "package", "deny", false, nil, now),
		// NuGet collision: permanent Contoso.Lib vs expiring contoso.lib → keep Contoso.Lib (renamed).
		"contoso_permanent": ins("nuget", "Contoso.Lib", "1.0.0", "version", "allow", false, nil, now),
		"contoso_expiring":  ins("nuget", "contoso.lib", "1.0.0", "version", "allow", false, &expiry, now),
		// Revoked legacy row is renamed too (no unique constraint on revoked rows).
		"revoked": ins("nuget", "Old.Pkg", "", "package", "allow", true, nil, now),
		// npm is case-sensitive: untouched.
		"npm": ins("npm", "Left-Pad", "", "package", "allow", false, nil, now),
	}
	return projectID, ids
}

// useLegacyUniqueActiveIndex puts back the case-exact unique index of
// migration 026 (the schema before data migration 045), so a fixture can hold
// the legacy NuGet `Foo` + `foo` pair that the current index rejects.
func useLegacyUniqueActiveIndex(t *testing.T, db *GateDB) {
	t.Helper()
	_, err := db.Exec(`DROP INDEX IF EXISTS idx_policy_overrides_unique_active`)
	require.NoError(t, err)
	_, err = db.Exec(`CREATE UNIQUE INDEX idx_policy_overrides_unique_active
		ON policy_overrides(ecosystem, name, version, scope, COALESCE(project_id, 0), kind)
		WHERE revoked = FALSE`)
	require.NoError(t, err)
}

type overrideNameRow struct {
	Name    string `db:"name"`
	Revoked bool   `db:"revoked"`
	Reason  string `db:"reason"`
}

func readOverride(t *testing.T, db *GateDB, id int64) overrideNameRow {
	t.Helper()
	var r overrideNameRow
	require.NoError(t, db.Get(&r, db.Rebind(`SELECT name, revoked, reason FROM policy_overrides WHERE id = ?`), id))
	return r
}

func assertOverrideNamesMigrated(t *testing.T, db *GateDB, ids map[string]int64) {
	t.Helper()
	assert.Equal(t, overrideNameRow{Name: "pyyaml", Reason: "legacy"}, readOverride(t, db, ids["pyyaml"]))

	keep := readOverride(t, db, ids["foo_bar_permanent"])
	assert.Equal(t, "foo-bar", keep.Name)
	assert.False(t, keep.Revoked, "the permanent row wins over the expiring one")
	drop := readOverride(t, db, ids["foo_bar_expiring"])
	assert.True(t, drop.Revoked, "the duplicate is revoked, not deleted")
	assert.Equal(t, "foo-bar", drop.Name)
	assert.Contains(t, drop.Reason, "legacy")
	assert.Contains(t, drop.Reason, "migration 025")

	deny := readOverride(t, db, ids["foo_bar_deny"])
	assert.Equal(t, "foo-bar", deny.Name)
	assert.False(t, deny.Revoked, "a DENY never collides with an ALLOW")

	assert.Equal(t, "corp-tool", readOverride(t, db, ids["corp_pypi"]).Name)
	assert.Equal(t, "corp.lib", readOverride(t, db, ids["corp_nuget"]).Name)

	ck := readOverride(t, db, ids["contoso_permanent"])
	assert.Equal(t, "contoso.lib", ck.Name)
	assert.False(t, ck.Revoked)
	assert.True(t, readOverride(t, db, ids["contoso_expiring"]).Revoked)

	rv := readOverride(t, db, ids["revoked"])
	assert.Equal(t, "old.pkg", rv.Name)
	assert.Equal(t, "legacy", rv.Reason, "an already revoked row keeps its reason")

	assert.Equal(t, "Left-Pad", readOverride(t, db, ids["npm"]).Name)
}

func runOverrideNameMigrationTest(t *testing.T, db *GateDB) {
	_, ids := overrideNameFixture(t, db)
	require.NoError(t, migrateOverrideCanonicalNames(context.Background(), db.DB))
	assertOverrideNamesMigrated(t, db, ids)

	// Idempotent: a second pass changes nothing.
	require.NoError(t, migrateOverrideCanonicalNames(context.Background(), db.DB))
	assertOverrideNamesMigrated(t, db, ids)
}

func TestMigrateOverrideCanonicalNames_SQLite_NormalisesAndRevokesDuplicates(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	runOverrideNameMigrationTest(t, db)
}

// Runs against a real PostgreSQL when SGW_TEST_POSTGRES_DSN points at a
// scratch database.
func TestMigrateOverrideCanonicalNames_Postgres_NormalisesAndRevokesDuplicates(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	defer db.Close()
	runOverrideNameMigrationTest(t, db)
}

func TestDataMigrations_IncludesOverrideCanonicalNames(t *testing.T) {
	found := false
	for _, m := range dataMigrations {
		if m.name == "025_override_canonical_names" {
			found = true
		}
	}
	assert.True(t, found, "the override name migration must be registered")
}

func runUniqueIndexMigrationTest(t *testing.T, db *GateDB) {
	_, ids := overrideNameFixture(t, db)
	require.NoError(t, migrateOverrideUniqueIndexCanonicalName(context.Background(), db.DB))
	// The legacy rows are canonicalised and de-duplicated on the way.
	ck := readOverride(t, db, ids["contoso_permanent"])
	assert.Equal(t, "contoso.lib", ck.Name)
	assert.False(t, ck.Revoked)
	drop := readOverride(t, db, ids["contoso_expiring"])
	assert.True(t, drop.Revoked)
	assert.Contains(t, drop.Reason, "migration 045")

	// The new index rejects a mixed-case NuGet duplicate of an active row.
	var pid int64
	require.NoError(t, db.Get(&pid, db.Rebind(`SELECT project_id FROM policy_overrides WHERE id = ?`), ids["contoso_permanent"]))
	_, err := db.Exec(db.Rebind(`INSERT INTO policy_overrides
		(ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, revoked)
		VALUES ('nuget', 'Contoso.Lib', '1.0.0', 'version', ?, 'allow', 'dup', 'test', ?, FALSE)`), pid, time.Now().UTC())
	assert.Error(t, err, "case-variant NuGet duplicate must violate the unique index")

	// Idempotent.
	require.NoError(t, migrateOverrideUniqueIndexCanonicalName(context.Background(), db.DB))
}

func TestMigrateOverrideUniqueIndexCanonicalName_SQLite_RejectsNuGetCaseVariant(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	runUniqueIndexMigrationTest(t, db)
}

func TestMigrateOverrideUniqueIndexCanonicalName_Postgres_RejectsNuGetCaseVariant(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	defer db.Close()
	runUniqueIndexMigrationTest(t, db)
}

func TestDataMigrations_UniqueIndexRunsAfterOverrideCanonicalNames(t *testing.T) {
	pos := map[string]int{}
	for i, m := range dataMigrations {
		pos[m.name] = i
	}
	require.Contains(t, pos, "045_override_unique_index_canonical_name")
	assert.Greater(t, pos["045_override_unique_index_canonical_name"], pos["025_override_canonical_names"])
}
