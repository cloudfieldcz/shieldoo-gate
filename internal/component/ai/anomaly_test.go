package ai_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component/ai"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// seedAnomalyHistory inserts a component with seven finished baseline runs
// (CRITICAL+HIGH alternating 1/2) plus the triggering run, and returns the
// component and triggering run ids. Uses RETURNING id so it runs on both
// SQLite and PostgreSQL.
func seedAnomalyHistory(t *testing.T, db *config.GateDB) (componentID, runID int64) {
	t.Helper()
	ctx := context.Background()
	name := fmt.Sprintf("anomaly-%d", time.Now().UnixNano())
	require.NoError(t, db.QueryRowxContext(ctx,
		`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (1, ?, 'pypi', TRUE) RETURNING id`,
		name).Scan(&componentID))
	insertRun := func(critical, high int64) int64 {
		var id int64
		require.NoError(t, db.QueryRowxContext(ctx,
			`INSERT INTO scan_runs (component_id, trigger, status, sbom_blob_path, sbom_size_bytes, sbom_sha256, started_at, critical_count, high_count)
			 VALUES (?, 'upload', 'done', 'sboms/x.json', 1, 'abc', ?, ?, ?) RETURNING id`,
			componentID, time.Now().UTC().Add(-time.Hour), critical, high).Scan(&id))
		return id
	}
	for i := range 7 {
		insertRun(0, int64(1+i%2))
	}
	return componentID, insertRun(50, 50)
}

func assertAnomalyPersisted(t *testing.T, db *config.GateDB) {
	t.Helper()
	componentID, runID := seedAnomalyHistory(t, db)
	det := ai.NewAnomalyDetector(ai.AnomalyConfig{}, db, nil)

	got, err := det.Evaluate(context.Background(), componentID, runID, 100)
	require.NoError(t, err)
	require.NotNil(t, got, "a 100 CRITICAL+HIGH spike over a ~1.5 baseline is an anomaly")
	require.NotZero(t, got.ID, "the returned anomaly must carry the persisted row id")

	var stored int64
	require.NoError(t, db.GetContext(context.Background(), &stored,
		`SELECT id FROM anomalies WHERE component_id = ? AND triggering_run_id = ?`, componentID, runID))
	assert.Equal(t, stored, got.ID)
}

func TestAnomalyDetectorEvaluate_Spike_ReturnsPersistedID(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	assertAnomalyPersisted(t, db)
}

// lib/pq does not implement LastInsertId: the anomaly id used to come back 0
// on PostgreSQL. Runs when SGW_TEST_POSTGRES_DSN points at a scratch database.
func TestAnomalyDetectorEvaluate_Postgres_ReturnsPersistedID(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := config.InitDB(config.DatabaseConfig{Backend: "postgres", Postgres: config.PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	assertAnomalyPersisted(t, db)
}
