package config

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Refs #408.

type revokeAuditRow struct {
	ProjectID    sql.NullInt64 `db:"project_id"`
	Reason       string        `db:"reason"`
	UserEmail    string        `db:"user_email"`
	MetadataJSON string        `db:"metadata_json"`
}

func runRevocationAuditTest(t *testing.T, db *GateDB) {
	projectID, ids := overrideNameFixture(t, db)
	require.NoError(t, migrateOverrideCanonicalNames(context.Background(), db.DB))

	var rows []revokeAuditRow
	require.NoError(t, db.Select(&rows, db.Rebind(`SELECT project_id, reason, user_email, metadata_json
		FROM audit_log WHERE event_type = 'OVERRIDE_REVOKED' AND project_id = ? ORDER BY id`), projectID))
	// Two collision groups in the fixture: foo-bar (pypi) and contoso.lib (nuget).
	require.Len(t, rows, 2)
	byOverride := map[string]revokeAuditRow{}
	for _, r := range rows {
		byOverride[r.MetadataJSON] = r
		assert.Equal(t, "migration:025", r.UserEmail)
		assert.Contains(t, r.Reason, "migration 025")
	}
	fooMeta := fmt.Sprintf(`{"override_id":%d,"kept_override_id":%d,"migration":"025"}`, ids["foo_bar_expiring"], ids["foo_bar_permanent"])
	require.Contains(t, byOverride, fooMeta)
	assert.Equal(t, projectID, byOverride[fooMeta].ProjectID.Int64)
	contosoMeta := fmt.Sprintf(`{"override_id":%d,"kept_override_id":%d,"migration":"025"}`, ids["contoso_expiring"], ids["contoso_permanent"])
	assert.Contains(t, byOverride, contosoMeta)

	// Idempotent: a second pass revokes nothing and writes no new audit row.
	require.NoError(t, migrateOverrideCanonicalNames(context.Background(), db.DB))
	var n int
	require.NoError(t, db.Get(&n, db.Rebind(`SELECT COUNT(*) FROM audit_log WHERE event_type = 'OVERRIDE_REVOKED' AND project_id = ?`), projectID))
	assert.Equal(t, 2, n)
}

func TestMigrateOverrideCanonicalNames_SQLite_RevocationWritesAuditRow(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()
	runRevocationAuditTest(t, db)
}

func TestMigrateOverrideCanonicalNames_Postgres_RevocationWritesAuditRow(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	defer db.Close()
	runRevocationAuditTest(t, db)
}

// scratchPostgresDSN creates an empty database next to the one in
// SGW_TEST_POSTGRES_DSN and returns its DSN; it is dropped on cleanup.
func scratchPostgresDSN(t *testing.T, dsn string) string {
	t.Helper()
	admin, err := sqlx.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { admin.Close() })
	name := fmt.Sprintf("sgw_mig_lock_%d", time.Now().UnixNano())
	_, err = admin.Exec(`CREATE DATABASE ` + name)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = admin.Exec(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`)
	})
	u, err := url.Parse(dsn)
	require.NoError(t, err)
	u.Path = "/" + name
	return u.String()
}

// Several replicas starting together against a fresh PostgreSQL must all
// come up: the migration lock serialises schema and data migrations, so no
// replica fails on the schema_migrations / data_migrations primary key or a
// half-applied migration.
func TestInitDB_Postgres_ConcurrentReplicas_AllSucceed(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	for round := 0; round < 3; round++ {
		scratch := scratchPostgresDSN(t, dsn)
		const replicas = 4
		var wg sync.WaitGroup
		errs := make([]error, replicas)
		start := make(chan struct{})
		for i := 0; i < replicas; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				db, err := InitDB(DatabaseConfig{Backend: "postgres", Postgres: PostgresConfig{DSN: scratch}})
				if err == nil {
					db.Close()
				}
				errs[i] = err
			}(i)
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			assert.NoError(t, err, "round %d replica %d", round, i)
		}
	}
}

func TestWithPostgresMigrationLock_SecondCaller_WaitsForFirst(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	held := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- withPostgresMigrationLock(dsn, func() error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held

	secondRan := make(chan time.Time, 1)
	secondDone := make(chan error, 1)
	go func() {
		secondDone <- withPostgresMigrationLock(dsn, func() error {
			secondRan <- time.Now()
			return nil
		})
	}()

	select {
	case <-secondRan:
		t.Fatal("second caller entered while the lock was held")
	case <-time.After(300 * time.Millisecond):
	}
	releasedAt := time.Now()
	close(release)
	require.NoError(t, <-firstDone)
	require.NoError(t, <-secondDone)
	assert.False(t, (<-secondRan).Before(releasedAt))
}
