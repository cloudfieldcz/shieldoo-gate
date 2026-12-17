package scheduler_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sync"
	"testing"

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
