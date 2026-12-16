package component_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// TestIgnoreExpiry_Postgres_ExpiredIgnoreNotActiveAndSwept runs the active-ignore
// predicate and the expiry sweep against a real PostgreSQL (TIMESTAMPTZ comparison
// with a bound time.Time) when SGW_TEST_POSTGRES_DSN is set.
func TestIgnoreExpiry_Postgres_ExpiredIgnoreNotActiveAndSwept(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := config.InitDB(config.DatabaseConfig{Backend: "postgres", Postgres: config.PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	store := component.NewStore(db)
	audit := &expiryAudit{}
	svc := component.NewIgnoreService(component.IgnoreServiceConfig{}, store, audit)

	var projectID, componentID, runID int64
	require.NoError(t, db.QueryRowx(`SELECT id FROM projects ORDER BY id LIMIT 1`).Scan(&projectID))
	require.NoError(t, db.QueryRowx(
		`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (?, ?, 'pypi', TRUE) RETURNING id`,
		projectID, fmt.Sprintf("expiry-pg-%d", time.Now().UnixNano())).Scan(&componentID))
	require.NoError(t, db.QueryRowx(
		`INSERT INTO scan_runs
		   (component_id, trigger, status, sbom_blob_path, sbom_size_bytes, sbom_format, sbom_sha256,
		    started_at, finished_at, scanner_status, critical_count, high_count, medium_count, low_count,
		    new_critical_count, new_high_count, component_count)
		 VALUES (?, 'upload', 'done', 'sboms/x.json', 0, 'cyclonedx-json', '',
		         CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'ok', 0, 0, 0, 0, 0, 0, 0) RETURNING id`,
		componentID).Scan(&runID))

	past := time.Now().UTC().Add(-time.Minute)
	future := time.Now().UTC().Add(time.Hour)
	expired := createIgnoreExpiring(t, store, componentID, "CVE-2026-1111", "urllib3", &past)
	live := createIgnoreExpiring(t, store, componentID, "CVE-2026-2222", "urllib3", &future)

	mapping, err := store.FindActiveIgnoresForRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, map[component.IgnoreKey]int64{
		{CVEID: "CVE-2026-2222", PackageName: "urllib3"}: live.ID,
	}, mapping)

	_, err = svc.ExpireDue(ctx, time.Now().UTC())
	require.NoError(t, err)
	got, err := store.GetIgnore(ctx, expired.ID)
	require.NoError(t, err)
	assert.NotNil(t, got.RevokedAt)
	got, err = store.GetIgnore(ctx, live.ID)
	require.NoError(t, err)
	assert.Nil(t, got.RevokedAt)
	assert.GreaterOrEqual(t, audit.countOf(model.EventIgnoreExpired), 1)
}
