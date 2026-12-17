package scheduler_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scheduler"
)

// hookBlobStore is an in-memory cache.BlobStore whose onGet hook runs before
// a GetBlob of one path, once. It places a concurrent SBOM upload exactly
// between the sweep reading the old SBOM and submitting the replay.
type hookBlobStore struct {
	mu     sync.Mutex
	blobs  map[string][]byte
	onPath string
	onGet  func()
}

var _ cache.BlobStore = (*hookBlobStore)(nil)

func (m *hookBlobStore) PutBlob(_ context.Context, path string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.blobs[path] = data
	return nil
}

func (m *hookBlobStore) GetBlob(_ context.Context, path string) ([]byte, error) {
	m.mu.Lock()
	hook := m.onGet
	if hook != nil && path == m.onPath {
		m.onGet = nil
	} else {
		hook = nil
	}
	m.mu.Unlock()
	if hook != nil {
		hook()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.blobs[path]
	if !ok {
		return nil, cache.ErrBlobNotFound
	}
	return b, nil
}

func (m *hookBlobStore) DeleteBlob(_ context.Context, path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.blobs, path)
	return nil
}

func (m *hookBlobStore) StatBlob(_ context.Context, path string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.blobs[path]
	if !ok {
		return 0, cache.ErrBlobNotFound
	}
	return int64(len(b)), nil
}

func (m *hookBlobStore) GetBlobStream(context.Context, string) (io.ReadCloser, int64, error) {
	return nil, 0, cache.ErrBlobNotFound
}

func sbomBody(version string) []byte {
	return []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"foo","version":"` + version + `"}]}`)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type raceFixture struct {
	db          *config.GateDB
	blobs       *hookBlobStore
	svc         component.ScanService
	componentID int64
	firstRunID  int64
}

// newRaceFixture uploads and scans one SBOM (v1) for a fresh component, so the
// component's last_scan_id points at a done run the sweep will replay.
func newRaceFixture(t *testing.T) raceFixture {
	t.Helper()
	db := reaperTestDB(t)
	blobs := &hookBlobStore{blobs: map[string][]byte{}}
	store := component.NewStore(db)
	svc := component.NewScanService(component.ScanServiceConfig{}, component.ScanServiceDeps{DB: db, Store: store, Blob: blobs})
	componentID := seedReaperComponent(t, db, "race-image")
	ctx := context.Background()

	body := sbomBody("1.0")
	run, err := svc.Submit(ctx, componentID, bytes.NewReader(body), int64(len(body)), "application/vnd.cyclonedx+json", component.TriggerUpload, "ci")
	require.NoError(t, err)
	require.NoError(t, svc.Run(ctx, run.ID))
	require.Equal(t, run.ID, lastScanID(t, db, componentID))
	return raceFixture{db: db, blobs: blobs, svc: svc, componentID: componentID, firstRunID: run.ID}
}

func lastScanID(t *testing.T, db *config.GateDB, componentID int64) int64 {
	t.Helper()
	var id int64
	require.NoError(t, db.Get(&id, `SELECT last_scan_id FROM components WHERE id = ?`, componentID))
	return id
}

// publishedSBOMSHA returns the SBOM sha256 of the run last_scan_id points at:
// the SBOM whose findings and package inventory the component publishes.
func publishedSBOMSHA(t *testing.T, db *config.GateDB, componentID int64) string {
	t.Helper()
	var sha string
	require.NoError(t, db.Get(&sha,
		`SELECT sr.sbom_sha256 FROM components c JOIN scan_runs sr ON sr.id = c.last_scan_id WHERE c.id = ?`, componentID))
	return sha
}

// An SBOM upload that lands while the sweep holds the old run id (here: after
// the sweep read the old SBOM, before it submitted the replay) must stay the
// published scan. Before #423 the replay got a higher run id and
// SetLastScanID moved last_scan_id onto the replayed old SBOM.
func TestManifestRescan_UploadDoneDuringSweep_UploadStaysPublished(t *testing.T) {
	f := newRaceFixture(t)
	ctx := context.Background()
	first, err := f.svc.Get(ctx, f.firstRunID)
	require.NoError(t, err)

	newBody := sbomBody("2.0")
	var uploadID int64
	f.blobs.onPath = first.SBOMBlobPath
	f.blobs.onGet = func() {
		run, err := f.svc.Submit(ctx, f.componentID, bytes.NewReader(newBody), int64(len(newBody)), "application/vnd.cyclonedx+json", component.TriggerUpload, "ci")
		require.NoError(t, err)
		require.NoError(t, f.svc.Run(ctx, run.ID))
		uploadID = run.ID
	}

	scheduler.NewManifestRescanScheduler(scheduler.ManifestRescanConfig{}, f.db, nil, f.svc).RunOnce(ctx)

	require.NotZero(t, uploadID, "the hook must have run")
	assert.Equal(t, sha256Hex(newBody), publishedSBOMSHA(t, f.db, f.componentID),
		"the replay of the old SBOM must not supersede the newer upload")
}

// The same race with the upload still pending when the replay is submitted:
// the replay must not take a higher id than the in-flight upload, or the
// upload's SetLastScanID is refused when it finishes later.
func TestManifestRescan_UploadPendingDuringSweep_UploadPublishedWhenItFinishes(t *testing.T) {
	f := newRaceFixture(t)
	ctx := context.Background()
	first, err := f.svc.Get(ctx, f.firstRunID)
	require.NoError(t, err)

	newBody := sbomBody("2.0")
	var uploadID int64
	f.blobs.onPath = first.SBOMBlobPath
	f.blobs.onGet = func() {
		run, err := f.svc.Submit(ctx, f.componentID, bytes.NewReader(newBody), int64(len(newBody)), "application/vnd.cyclonedx+json", component.TriggerUpload, "ci")
		require.NoError(t, err)
		uploadID = run.ID
	}

	scheduler.NewManifestRescanScheduler(scheduler.ManifestRescanConfig{}, f.db, nil, f.svc).RunOnce(ctx)
	require.NotZero(t, uploadID, "the hook must have run")
	require.NoError(t, f.svc.Run(ctx, uploadID))

	assert.Equal(t, uploadID, lastScanID(t, f.db, f.componentID))
	assert.Equal(t, sha256Hex(newBody), publishedSBOMSHA(t, f.db, f.componentID))
}

// Guard for the normal path: without a concurrent upload the sweep replays
// the current SBOM as a new rescan run, which becomes the published scan.
func TestManifestRescan_NoConcurrentUpload_ReplayPublished(t *testing.T) {
	f := newRaceFixture(t)
	ctx := context.Background()

	scheduler.NewManifestRescanScheduler(scheduler.ManifestRescanConfig{}, f.db, nil, f.svc).RunOnce(ctx)

	latest := lastScanID(t, f.db, f.componentID)
	assert.Greater(t, latest, f.firstRunID)
	run, err := f.svc.Get(ctx, latest)
	require.NoError(t, err)
	assert.Equal(t, component.TriggerRescan, run.Trigger)
	assert.Equal(t, component.StatusDone, run.Status)
	assert.Equal(t, sha256Hex(sbomBody("1.0")), run.SBOMSHA256)
}

// healDBs returns a file-backed SQLite always and PostgreSQL when
// SGW_TEST_POSTGRES_DSN is set.
func healDBs(t *testing.T) map[string]*config.GateDB {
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

// A done run left above last_scan_id by a failed pointer update (before
// #423 the done status and the pointer were two writes) made every replay
// superseded, so the component was never rescanned again. The next sweep must
// heal the pointer and rescan the newest SBOM.
func TestManifestRescan_DoneRunAbovePointer_NextSweepHeals(t *testing.T) {
	for name, db := range healDBs(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			blobs := &hookBlobStore{blobs: map[string][]byte{}}
			svc := component.NewScanService(component.ScanServiceConfig{}, component.ScanServiceDeps{DB: db, Store: component.NewStore(db), Blob: blobs})
			var projectID, componentID int64
			require.NoError(t, db.QueryRowx(`SELECT id FROM projects ORDER BY id LIMIT 1`).Scan(&projectID))
			require.NoError(t, db.QueryRowx(
				`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (?, ?, 'oci', TRUE) RETURNING id`,
				projectID, fmt.Sprintf("heal-%d", time.Now().UnixNano())).Scan(&componentID))

			v1 := sbomBody("1.0")
			first, err := svc.Submit(ctx, componentID, bytes.NewReader(v1), int64(len(v1)), "application/vnd.cyclonedx+json", component.TriggerUpload, "ci")
			require.NoError(t, err)
			require.NoError(t, svc.Run(ctx, first.ID))
			v2 := sbomBody("2.0")
			stuck, err := svc.Submit(ctx, componentID, bytes.NewReader(v2), int64(len(v2)), "application/vnd.cyclonedx+json", component.TriggerUpload, "ci")
			require.NoError(t, err)
			// The failed pointer update: done, but last_scan_id still on first.
			_, err = db.Exec(`UPDATE scan_runs SET status = 'done', finished_at = CURRENT_TIMESTAMP WHERE id = ?`, stuck.ID)
			require.NoError(t, err)
			require.Equal(t, first.ID, lastScanID(t, db, componentID))

			scheduler.NewManifestRescanScheduler(scheduler.ManifestRescanConfig{}, db, nil, svc).RunOnce(ctx)

			latest := lastScanID(t, db, componentID)
			assert.Greater(t, latest, stuck.ID, "the sweep rescanned the component")
			run, err := svc.Get(ctx, latest)
			require.NoError(t, err)
			assert.Equal(t, component.TriggerRescan, run.Trigger)
			assert.Equal(t, sha256Hex(v2), run.SBOMSHA256, "the newest done SBOM was replayed")
		})
	}
}

// supersedingScanService always reports a superseded replay.
type supersedingScanService struct{ component.ScanService }

func (supersedingScanService) Replay(context.Context, int64, int64, string, string) (*component.ScanRun, error) {
	return nil, component.ErrReplaySuperseded
}

// One superseded sweep is a benign overlap (INFO); a component superseded on
// consecutive sweeps is never rescanned and must be loud (WARN, stuck=true).
func TestManifestRescan_SupersededConsecutiveSweeps_EscalatesToWarn(t *testing.T) {
	db := reaperTestDB(t)
	id := seedReaperComponent(t, db, "always-superseded")
	_, err := db.Exec(`UPDATE components SET last_scan_id = 1 WHERE id = ?`, id)
	require.NoError(t, err)
	s := scheduler.NewManifestRescanScheduler(scheduler.ManifestRescanConfig{}, db, nil, supersedingScanService{})

	buf := captureLogs(t)
	s.RunOnce(context.Background())
	first := buf.String()
	assert.Contains(t, first, `"level":"info"`)
	assert.Contains(t, first, `"consecutive_sweeps":1`)
	assert.NotContains(t, first, `"level":"warn"`)

	buf.Reset()
	s.RunOnce(context.Background())
	second := buf.String()
	assert.Contains(t, second, `"level":"warn"`)
	assert.Contains(t, second, `"consecutive_sweeps":2`)
	assert.Contains(t, second, `"stuck":true`)
}
