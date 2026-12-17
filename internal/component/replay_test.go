package component_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// replayDBs returns a file-backed SQLite (an in-memory database is private to
// each pool connection, so it cannot show lock contention) always, and
// PostgreSQL when SGW_TEST_POSTGRES_DSN is set, so the compare-and-set of
// CreateReplayScanRun is exercised on both.
func replayDBs(t *testing.T) map[string]*config.GateDB {
	t.Helper()
	sqlite, err := config.InitDB(config.DatabaseConfig{Backend: "sqlite", SQLite: config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "gate.db")}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlite.Close() })
	dbs := map[string]*config.GateDB{"sqlite": sqlite}
	if dsn := os.Getenv("SGW_TEST_POSTGRES_DSN"); dsn != "" {
		db, err := config.InitDB(config.DatabaseConfig{Backend: "postgres", Postgres: config.PostgresConfig{DSN: dsn}})
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		dbs["postgres"] = db
	}
	return dbs
}

func replayComponent(t *testing.T, db *config.GateDB) int64 {
	t.Helper()
	var projectID, id int64
	require.NoError(t, db.QueryRowx(`SELECT id FROM projects ORDER BY id LIMIT 1`).Scan(&projectID))
	require.NoError(t, db.QueryRowx(
		`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (?, ?, 'oci', TRUE) RETURNING id`,
		projectID, fmt.Sprintf("replay-%d", time.Now().UnixNano())).Scan(&id))
	return id
}

func replaySBOM(version string) []byte {
	return []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"foo","version":"` + version + `"}]}`)
}

// uploadAndRun submits and scans one SBOM, so the component's last_scan_id
// points at a done run.
func uploadAndRun(t *testing.T, svc component.ScanService, componentID int64, version string) int64 {
	t.Helper()
	body := replaySBOM(version)
	run, err := svc.Submit(context.Background(), componentID, bytes.NewReader(body), int64(len(body)),
		"application/vnd.cyclonedx+json", component.TriggerUpload, "ci")
	require.NoError(t, err)
	require.NoError(t, svc.Run(context.Background(), run.ID))
	return run.ID
}

func countRuns(t *testing.T, db *config.GateDB, componentID int64) int {
	t.Helper()
	var n int
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM scan_runs WHERE component_id = ?`, componentID))
	return n
}

func newReplayService(db *config.GateDB, blobs *memBlobStore) component.ScanService {
	return component.NewScanService(component.ScanServiceConfig{}, component.ScanServiceDeps{
		DB: db, Store: component.NewStore(db), Blob: blobs,
	})
}

func TestCreateReplayScanRun_SourceIsNewest_CreatesPendingRun(t *testing.T) {
	for name, db := range replayDBs(t) {
		t.Run(name, func(t *testing.T) {
			svc := newReplayService(db, newMemBlobStore())
			componentID := replayComponent(t, db)
			source := uploadAndRun(t, svc, componentID, "1.0")

			run, err := svc.Replay(context.Background(), componentID, source, component.TriggerRescan, "scheduler")
			require.NoError(t, err)
			assert.Greater(t, run.ID, source)
			assert.Equal(t, component.StatusPending, run.Status)
			assert.Equal(t, component.TriggerRescan, run.Trigger)
			assert.NotEmpty(t, run.SBOMBlobPath)
		})
	}
}

func TestCreateReplayScanRun_NewerScanExists_ReturnsSuperseded(t *testing.T) {
	cases := map[string]func(t *testing.T, db *config.GateDB, store *component.Store, componentID, source int64){
		"last_scan_id moved": func(t *testing.T, db *config.GateDB, _ *component.Store, componentID, _ int64) {
			_, err := db.Exec(`UPDATE components SET last_scan_id = NULL WHERE id = ?`, componentID)
			require.NoError(t, err)
		},
		"upload pending": func(t *testing.T, _ *config.GateDB, store *component.Store, componentID, _ int64) {
			_, err := store.CreateScanRun(context.Background(), componentID, component.TriggerUpload, "", "x", "cyclonedx-json", 1)
			require.NoError(t, err)
		},
		"upload done, pointer not moved yet": func(t *testing.T, db *config.GateDB, store *component.Store, componentID, _ int64) {
			run, err := store.CreateScanRun(context.Background(), componentID, component.TriggerUpload, "", "x", "cyclonedx-json", 1)
			require.NoError(t, err)
			_, err = db.Exec(`UPDATE scan_runs SET status = 'done' WHERE id = ?`, run.ID)
			require.NoError(t, err)
		},
	}
	for dbName, db := range replayDBs(t) {
		for label, setup := range cases {
			t.Run(dbName+"/"+label, func(t *testing.T) {
				store := component.NewStore(db)
				componentID := replayComponent(t, db)
				source := uploadAndRun(t, newReplayService(db, newMemBlobStore()), componentID, "1.0")
				setup(t, db, store, componentID, source)
				before := countRuns(t, db, componentID)

				_, err := store.CreateReplayScanRun(context.Background(), componentID, source, component.TriggerRescan, "", "x", "cyclonedx-json", 1)
				assert.ErrorIs(t, err, component.ErrReplaySuperseded)
				assert.Equal(t, before, countRuns(t, db, componentID), "a superseded replay inserts nothing")
			})
		}
	}
}

// A failed run above the source does not supersede it: it published nothing,
// and blocking on it would stop rescans until the next upload.
func TestCreateReplayScanRun_FailedRunAbove_CreatesRun(t *testing.T) {
	for name, db := range replayDBs(t) {
		t.Run(name, func(t *testing.T) {
			store := component.NewStore(db)
			componentID := replayComponent(t, db)
			source := uploadAndRun(t, newReplayService(db, newMemBlobStore()), componentID, "1.0")
			failed, err := store.CreateScanRun(context.Background(), componentID, component.TriggerUpload, "", "x", "cyclonedx-json", 1)
			require.NoError(t, err)
			_, err = db.Exec(`UPDATE scan_runs SET status = 'failed' WHERE id = ?`, failed.ID)
			require.NoError(t, err)

			run, err := store.CreateReplayScanRun(context.Background(), componentID, source, component.TriggerRescan, "", "x", "cyclonedx-json", 1)
			require.NoError(t, err)
			assert.Greater(t, run.ID, failed.ID)
		})
	}
}

// An upload whose run row is inserted but not yet committed holds the
// component row lock; a replay waits for it and then sees the upload, instead
// of taking a higher run id past an invisible upload (PostgreSQL READ
// COMMITTED would otherwise miss the uncommitted row).
func TestCreateReplayScanRun_UploadInFlight_WaitsAndReturnsSuperseded(t *testing.T) {
	for name, db := range replayDBs(t) {
		t.Run(name, func(t *testing.T) {
			store := component.NewStore(db)
			componentID := replayComponent(t, db)
			source := uploadAndRun(t, newReplayService(db, newMemBlobStore()), componentID, "1.0")
			ctx := context.Background()

			// The upload's createScanRun transaction, held open after the insert.
			tx, err := db.BeginTxx(ctx, nil)
			require.NoError(t, err)
			_, err = tx.ExecContext(ctx, `UPDATE components SET last_scan_id = last_scan_id WHERE id = ?`, componentID)
			require.NoError(t, err)
			var uploadID int64
			require.NoError(t, tx.QueryRowxContext(ctx,
				`INSERT INTO scan_runs (component_id, trigger, status, sbom_blob_path, sbom_size_bytes, sbom_format, sbom_sha256, started_at)
				 VALUES (?, 'upload', 'pending', '', 1, 'cyclonedx-json', 'x', ?) RETURNING id`,
				componentID, time.Now().UTC()).Scan(&uploadID))

			done := make(chan error, 1)
			go func() {
				_, err := store.CreateReplayScanRun(ctx, componentID, source, component.TriggerRescan, "", "x", "cyclonedx-json", 1)
				done <- err
			}()
			select {
			case err := <-done:
				_ = tx.Rollback()
				t.Fatalf("replay returned while the upload held the component lock: %v", err)
			case <-time.After(200 * time.Millisecond):
			}
			require.NoError(t, tx.Commit())

			select {
			case err := <-done:
				assert.ErrorIs(t, err, component.ErrReplaySuperseded)
			case <-time.After(10 * time.Second):
				t.Fatal("replay did not finish after the upload committed")
			}
		})
	}
}

// CLAUDE.md invariant 7: the replayed SBOM is re-verified against
// scan_runs.sbom_sha256; a tampered blob is marked and no run is created.
func TestScanServiceReplay_TamperedSBOM_RefusedAndMarked(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	svc := newReplayService(db, blobs)
	componentID := replayComponent(t, db)
	source := uploadAndRun(t, svc, componentID, "1.0")
	run, err := svc.Get(context.Background(), source)
	require.NoError(t, err)
	blobs.blobs[run.SBOMBlobPath] = replaySBOM("6.6.6")
	before := countRuns(t, db, componentID)

	_, err = svc.Replay(context.Background(), componentID, source, component.TriggerRescan, "scheduler")
	require.Error(t, err)
	assert.Equal(t, before, countRuns(t, db, componentID))
	run, err = svc.Get(context.Background(), source)
	require.NoError(t, err)
	assert.True(t, run.IntegrityViolated)
}

func TestScanServiceReplay_RunOfOtherComponent_ReturnsError(t *testing.T) {
	db := newTestDB(t)
	svc := newReplayService(db, newMemBlobStore())
	a := replayComponent(t, db)
	b := replayComponent(t, db)
	source := uploadAndRun(t, svc, a, "1.0")

	_, err := svc.Replay(context.Background(), b, source, component.TriggerRescan, "scheduler")
	require.Error(t, err)
	assert.Equal(t, 0, countRuns(t, db, b))
}

// markDoneWithoutPointer simulates the pre-#423 failure: a run reached done
// but the separate last_scan_id update failed (or the process died first).
func markDoneWithoutPointer(t *testing.T, db *config.GateDB, runID int64) {
	t.Helper()
	_, err := db.Exec(`UPDATE scan_runs SET status = 'done', finished_at = CURRENT_TIMESTAMP WHERE id = ?`, runID)
	require.NoError(t, err)
}

func componentPointer(t *testing.T, db *config.GateDB, componentID int64) int64 {
	t.Helper()
	var id int64
	require.NoError(t, db.Get(&id, `SELECT last_scan_id FROM components WHERE id = ?`, componentID))
	return id
}

// A done run stuck above last_scan_id used to supersede every replay forever.
// Replay heals the pointer and replays the newest done run instead.
func TestScanServiceReplay_DoneRunAbovePointer_HealsAndReplaysNewest(t *testing.T) {
	for name, db := range replayDBs(t) {
		t.Run(name, func(t *testing.T) {
			blobs := newMemBlobStore()
			svc := newReplayService(db, blobs)
			ctx := context.Background()
			componentID := replayComponent(t, db)
			first := uploadAndRun(t, svc, componentID, "1.0")
			body := replaySBOM("2.0")
			stuck, err := svc.Submit(ctx, componentID, bytes.NewReader(body), int64(len(body)),
				"application/vnd.cyclonedx+json", component.TriggerUpload, "ci")
			require.NoError(t, err)
			markDoneWithoutPointer(t, db, stuck.ID)
			require.Equal(t, first, componentPointer(t, db, componentID))

			run, err := svc.Replay(ctx, componentID, first, component.TriggerRescan, "scheduler")
			require.NoError(t, err, "a stuck done run must not block the replay")
			assert.Equal(t, stuck.ID, componentPointer(t, db, componentID), "pointer healed to the newest done run")
			assert.Equal(t, stuck.SBOMSHA256, run.SBOMSHA256, "the newest done run's SBOM is replayed")

			require.NoError(t, svc.Run(ctx, run.ID))
			assert.Equal(t, run.ID, componentPointer(t, db, componentID))
		})
	}
}

func TestStoreHealLastScanID_PointerCurrent_NoChange(t *testing.T) {
	for name, db := range replayDBs(t) {
		t.Run(name, func(t *testing.T) {
			store := component.NewStore(db)
			componentID := replayComponent(t, db)
			first := uploadAndRun(t, newReplayService(db, newMemBlobStore()), componentID, "1.0")
			// A failed run above the pointer is not a published scan.
			failed, err := store.CreateScanRun(context.Background(), componentID, component.TriggerUpload, "", "x", "cyclonedx-json", 1)
			require.NoError(t, err)
			_, err = db.Exec(`UPDATE scan_runs SET status = 'failed' WHERE id = ?`, failed.ID)
			require.NoError(t, err)

			pointer, healed, err := store.HealLastScanID(context.Background(), componentID)
			require.NoError(t, err)
			assert.False(t, healed)
			require.NotNil(t, pointer)
			assert.Equal(t, first, *pointer)
		})
	}
}

// PublishScanRun writes the done status and the pointer together.
func TestStorePublishScanRun_PendingRun_DoneAndPointerTogether(t *testing.T) {
	for name, db := range replayDBs(t) {
		t.Run(name, func(t *testing.T) {
			store := component.NewStore(db)
			ctx := context.Background()
			componentID := replayComponent(t, db)
			run, err := store.CreateScanRun(ctx, componentID, component.TriggerUpload, "", "x", "cyclonedx-json", 1)
			require.NoError(t, err)

			require.NoError(t, store.PublishScanRun(ctx, componentID, run.ID, map[string]string{"engine": "stub"}, 1, 2, 3, 4, 0, 0, 5))
			got, err := store.GetScanRun(ctx, run.ID)
			require.NoError(t, err)
			assert.Equal(t, component.StatusDone, got.Status)
			assert.Equal(t, int64(2), got.HighCount)
			assert.Equal(t, run.ID, componentPointer(t, db, componentID))
		})
	}
}

// A run closed elsewhere (reaped) is not published: neither status nor
// pointer change.
func TestStorePublishScanRun_TerminalRun_ReturnsErrScanRunTerminalWritesNothing(t *testing.T) {
	for name, db := range replayDBs(t) {
		t.Run(name, func(t *testing.T) {
			store := component.NewStore(db)
			ctx := context.Background()
			componentID := replayComponent(t, db)
			first := uploadAndRun(t, newReplayService(db, newMemBlobStore()), componentID, "1.0")
			run, err := store.CreateScanRun(ctx, componentID, component.TriggerUpload, "", "x", "cyclonedx-json", 1)
			require.NoError(t, err)
			_, err = db.Exec(`UPDATE scan_runs SET status = 'failed' WHERE id = ?`, run.ID)
			require.NoError(t, err)

			err = store.PublishScanRun(ctx, componentID, run.ID, nil, 0, 0, 0, 0, 0, 0, 0)
			assert.ErrorIs(t, err, component.ErrScanRunTerminal)
			assert.Equal(t, first, componentPointer(t, db, componentID))
		})
	}
}
