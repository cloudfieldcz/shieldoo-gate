package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/auth"
	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// replayScanService records Replay calls and returns replayErr (or a run);
// Run is a no-op that signals ran. The other methods are unused.
type replayScanService struct {
	component.ScanService
	replayErr error

	mu    sync.Mutex
	calls []replayCall
	ran   chan int64
}

type replayCall struct {
	componentID, sourceRunID int64
	trigger                  string
}

func (f *replayScanService) Replay(_ context.Context, componentID, sourceRunID int64, trigger, _ string) (*component.ScanRun, error) {
	f.mu.Lock()
	f.calls = append(f.calls, replayCall{componentID, sourceRunID, trigger})
	f.mu.Unlock()
	if f.replayErr != nil {
		return nil, f.replayErr
	}
	return &component.ScanRun{ID: 4242, ComponentID: componentID}, nil
}

func (f *replayScanService) Run(_ context.Context, runID int64) error {
	f.ran <- runID
	return nil
}

func manualRescanServer(t *testing.T, scans *replayScanService) (*Server, *config.GateDB, int64, int64) {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	store := component.NewStore(db)

	res, err := db.Exec(`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (1, 'gate', 'oci', 1)`)
	require.NoError(t, err)
	componentID, err := res.LastInsertId()
	require.NoError(t, err)
	res, err = db.Exec(`INSERT INTO scan_runs
		   (component_id, trigger, status, sbom_blob_path, sbom_size_bytes, sbom_format, sbom_sha256, started_at)
		 VALUES (?, 'upload', 'done', 'sboms/x.json', 1, 'cyclonedx-json', 'abc', CURRENT_TIMESTAMP)`, componentID)
	require.NoError(t, err)
	runID, err := res.LastInsertId()
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE components SET last_scan_id = ? WHERE id = ?`, runID, componentID)
	require.NoError(t, err)

	srv := NewServer(db, nil, nil, nil)
	srv.SetVulnDeps(VulnDeps{
		Component:   component.NewService(component.ServiceConfig{}, store),
		ScanService: scans,
		Store:       store,
		Audit:       auth.NewAuditWriter(db),
	})
	return srv, db, componentID, runID
}

func postManualRescan(srv *Server, componentID int64) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/v1/vulnerabilities/components/%d/rescan", componentID), nil)
	req = withChiURLParam(req, "id", fmt.Sprint(componentID))
	rec := httptest.NewRecorder()
	srv.handleManualRescan(rec, req)
	return rec
}

func TestHandleManualRescan_LatestScan_ReplaysAndReturns202(t *testing.T) {
	scans := &replayScanService{ran: make(chan int64, 1)}
	srv, db, componentID, runID := manualRescanServer(t, scans)

	rec := postManualRescan(srv, componentID)

	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	var body map[string]int64
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, int64(4242), body["scan_run_id"])
	assert.Equal(t, []replayCall{{componentID, runID, component.TriggerManual}}, scans.calls)
	assert.Equal(t, int64(4242), <-scans.ran)
	assert.Equal(t, 1, countAuditRows(t, db, "rescan_triggered"))
}

// A newer scan (an upload that landed, or a scan still in flight) supersedes
// the replay: 409 with an explanation, no run, no rescan_triggered audit row
// (#423).
func TestHandleManualRescan_ReplaySuperseded_Returns409(t *testing.T) {
	scans := &replayScanService{replayErr: component.ErrReplaySuperseded, ran: make(chan int64, 1)}
	srv, db, componentID, _ := manualRescanServer(t, scans)

	rec := postManualRescan(srv, componentID)

	require.Equal(t, http.StatusConflict, rec.Code)
	var body map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Contains(t, body["error"], "in progress or a newer SBOM was scanned")
	assert.Equal(t, 0, countAuditRows(t, db, "rescan_triggered"))
	assert.Empty(t, scans.ran, "no scan may start")
}

func TestHandleManualRescan_ReplayFails_Returns500(t *testing.T) {
	scans := &replayScanService{replayErr: errors.New("scan_service: sbom integrity violation on download"), ran: make(chan int64, 1)}
	srv, db, componentID, _ := manualRescanServer(t, scans)

	rec := postManualRescan(srv, componentID)

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, 0, countAuditRows(t, db, "rescan_triggered"))
}

func TestHandleManualRescan_NoPriorScan_Returns400(t *testing.T) {
	scans := &replayScanService{ran: make(chan int64, 1)}
	srv, db, componentID, _ := manualRescanServer(t, scans)
	_, err := db.Exec(`UPDATE components SET last_scan_id = NULL WHERE id = ?`, componentID)
	require.NoError(t, err)

	rec := postManualRescan(srv, componentID)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Empty(t, scans.calls)
}

// A disabled project gets no scans (#417): 409, no run, no audit row.
func TestHandleManualRescan_DisabledProject_Returns409(t *testing.T) {
	scans := &replayScanService{ran: make(chan int64, 1)}
	srv, db, componentID, _ := manualRescanServer(t, scans)
	res, err := db.Exec(`INSERT INTO projects (label, created_at, created_via, enabled) VALUES ('off', CURRENT_TIMESTAMP, 'api', FALSE)`)
	require.NoError(t, err)
	pid, err := res.LastInsertId()
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE components SET project_id = ? WHERE id = ?`, pid, componentID)
	require.NoError(t, err)

	rec := postManualRescan(srv, componentID)

	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Empty(t, scans.calls)
	assert.Equal(t, 0, countAuditRows(t, db, "rescan_triggered"))
}
