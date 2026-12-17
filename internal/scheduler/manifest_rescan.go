package scheduler

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/semaphore"
)

// ManifestRescanConfig controls the periodic rescan loop.
type ManifestRescanConfig struct {
	Interval      time.Duration // default 6h
	MaxConcurrent int64         // default 4
	Timeout       time.Duration // per-component timeout; default 5m
}

func (c ManifestRescanConfig) withDefaults() ManifestRescanConfig {
	if c.Interval <= 0 {
		c.Interval = 6 * time.Hour
	}
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = 4
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Minute
	}
	return c
}

// ManifestRescanScheduler runs full-population rescans over enabled=1 components.
// Borrows the shape of internal/scheduler/rescan.go (ticker + semaphore) but the
// selection semantics are opposite: not a queue drain but a population sweep.
type ManifestRescanScheduler struct {
	cfg         ManifestRescanConfig
	db          *config.GateDB
	store       *component.Store
	scanService component.ScanService
	stop        chan struct{}
	doneC       chan struct{}
	running     atomic.Bool
	afterCycle  func(context.Context)

	// superseded counts, per component, the consecutive sweeps whose replay
	// was superseded by a newer scan. One is a benign overlap with an upload;
	// a component superseded sweep after sweep is never rescanned, so from the
	// second one on the skip logs at WARN (#423).
	supersededMu sync.Mutex
	superseded   map[int64]int
}

// NewManifestRescanScheduler constructs the scheduler.
func NewManifestRescanScheduler(cfg ManifestRescanConfig, db *config.GateDB, store *component.Store, scanService component.ScanService) *ManifestRescanScheduler {
	return &ManifestRescanScheduler{
		cfg:         cfg.withDefaults(),
		db:          db,
		store:       store,
		scanService: scanService,
		stop:        make(chan struct{}),
		doneC:       make(chan struct{}),
		superseded:  map[int64]int{},
	}
}

// WithAfterCycle registers a hook that runs after each sweep finishes (e.g. the
// per-project new-CRITICAL notifier). It is not called for a skipped overlapping cycle.
func (s *ManifestRescanScheduler) WithAfterCycle(fn func(context.Context)) *ManifestRescanScheduler {
	s.afterCycle = fn
	return s
}

// Start runs the scheduler loop until Stop is called.
func (s *ManifestRescanScheduler) Start(ctx context.Context) {
	go func() {
		defer close(s.doneC)
		t := time.NewTicker(s.cfg.Interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.stop:
				return
			case <-t.C:
				s.RunOnce(ctx)
			}
		}
	}()
}

// Stop signals the loop to exit.
func (s *ManifestRescanScheduler) Stop() {
	select {
	case <-s.stop:
		return
	default:
		close(s.stop)
	}
	<-s.doneC
}

// RescanEligibleComponentsQuery selects the components a rescan sweep will act on:
// enabled, in an enabled project (#417), and with no scan already in flight (a manual rescan, an upload, or a
// previous cycle). It is exported because StaleRunReaper's regression test asserts that
// reaping a wedged run puts its component back into this exact selection; a copy of the
// predicate in that test could silently drift from this one and stop being load-bearing.
//
// RescanEligibleComponent is its row shape, exported for the same reason: a redeclared
// struct with hand-copied `db` tags in the test would drift from the projection here.
const RescanEligibleComponentsQuery = `SELECT id, last_scan_id FROM components
	 WHERE enabled = TRUE
	   AND EXISTS (SELECT 1 FROM projects p WHERE p.id = components.project_id AND p.enabled = TRUE)
	   AND NOT EXISTS (
	     SELECT 1 FROM scan_runs sr
	     WHERE sr.component_id = components.id
	       AND sr.status IN ('pending', 'running')
	   )`

// RescanEligibleComponent is one row of RescanEligibleComponentsQuery. LastScanID is nil
// for a component that has never been scanned; the sweep skips those, since there is no
// SBOM to replay.
type RescanEligibleComponent struct {
	ID         int64  `db:"id"`
	LastScanID *int64 `db:"last_scan_id"`
}

// inFlightSkipWarnGrace is the floor on the grace period that splits the skip line by
// severity. Below the grace, an in-flight scan is almost certainly a manual rescan or an
// upload that merely overlapped the sweep; above it, the run has outlived every
// legitimate scan budget (the longest is the API's 10m detached context) and is a
// candidate wedge.
const inFlightSkipWarnGrace = 15 * time.Minute

// inFlightSkipGrace scales the floor by the per-component scan budget the operator has
// already configured, so raising rescan.timeout does not turn every legitimately slow
// scan into a WARN. No new knob and no coupling to the reaper: the scheduler already
// holds this timeout.
func (s *ManifestRescanScheduler) inFlightSkipGrace() time.Duration {
	grace := 2 * s.cfg.Timeout
	if grace < inFlightSkipWarnGrace {
		return inFlightSkipWarnGrace
	}
	return grace
}

// RunOnce performs a single rescan sweep with single-flight overlap protection.
func (s *ManifestRescanScheduler) RunOnce(ctx context.Context) {
	if !s.running.CompareAndSwap(false, true) {
		log.Info().Msg("manifest_rescan: previous cycle still running, skipping")
		return
	}
	defer s.running.Store(false)

	s.sweep(ctx)
	if s.afterCycle != nil {
		s.afterCycle(ctx)
	}
}

// sweep rescans every eligible component and waits for all of them.
func (s *ManifestRescanScheduler) sweep(ctx context.Context) {
	s.logInFlightSkips(ctx)

	var components []RescanEligibleComponent
	err := s.db.SelectContext(ctx, &components, RescanEligibleComponentsQuery)
	if err != nil {
		log.Warn().Err(err).Msg("manifest_rescan: select components")
		return
	}
	if len(components) == 0 {
		return
	}

	sem := semaphore.NewWeighted(s.cfg.MaxConcurrent)
	var wg sync.WaitGroup
	for _, c := range components {
		if c.LastScanID == nil {
			// No prior scan to replay; CI will push the first SBOM.
			continue
		}
		if err := sem.Acquire(ctx, 1); err != nil {
			break
		}
		wg.Add(1)
		go func(componentID, runID int64) {
			defer sem.Release(1)
			defer wg.Done()
			s.rescanOne(ctx, componentID, runID)
		}(c.ID, *c.LastScanID)
	}
	wg.Wait()
}

// logInFlightSkips reports every enabled component that the selection query below is
// about to exclude because it has a pending/running scan_runs row.
//
// This is the defect that let scan_runs.id=355 wedge a component for three months: the
// exclusion was completely silent, so nothing distinguished "no rescan needed" from
// "rescans permanently disabled for this component". Only components with a
// last_scan_id are reported — one without has never had an SBOM pushed and is skipped
// by rescanOne anyway, so its exclusion carries no information.
//
// Deliberately not rate-limited. At the default 6h cadence this is four lines a day per
// affected component, and StaleRunReaper bounds it in time: a genuinely wedged row is
// marked failed within its threshold, after which the line stops on its own.
// Suppressing repeats would reintroduce exactly the silence this exists to remove.
//
// Split by severity instead. Because the reaper clears a wedge within its threshold
// (<=1h) while this sweep only runs every 6h, in steady state almost every line here is
// a benign overlap with a manual rescan or an upload — so logging all of them at WARN
// would train the operator to ignore the one line that matters. Runs younger than
// inFlightSkipWarnGrace log at INFO; older ones log at WARN and carry stuck=true, so the
// candidate wedges are both loud and greppable. The 15m grace is an approximation: this
// scheduler does not know the reaper's configured threshold, but 15m already exceeds
// every legitimate scan budget (the longest is the API's 10m detached context).
func (s *ManifestRescanScheduler) logInFlightSkips(ctx context.Context) {
	type skipRow struct {
		ComponentID int64     `db:"component_id"`
		RunID       int64     `db:"run_id"`
		Status      string    `db:"status"`
		StartedAt   time.Time `db:"started_at"`
	}
	var skipped []skipRow
	err := s.db.SelectContext(ctx, &skipped,
		`SELECT c.id AS component_id, sr.id AS run_id, sr.status, sr.started_at
		 FROM components c
		 JOIN scan_runs sr ON sr.component_id = c.id
		 WHERE c.enabled = TRUE
		   AND c.last_scan_id IS NOT NULL
		   AND sr.status IN ('pending', 'running')
		 ORDER BY sr.id ASC`)
	if err != nil {
		log.Warn().Err(err).Msg("manifest_rescan: select in-flight components")
		return
	}
	now := time.Now().UTC()
	grace := s.inFlightSkipGrace()
	for _, r := range skipped {
		age := now.Sub(r.StartedAt).Round(time.Second)
		stuck := age > grace
		ev := log.Info()
		if stuck {
			ev = log.Warn()
		}
		ev.
			Int64("component_id", r.ComponentID).
			Int64("run_id", r.RunID).
			Str("run_status", r.Status).
			Str("age", age.String()).
			Str("grace", grace.String()).
			Bool("stuck", stuck).
			Msg("manifest_rescan: component skipped, scan already in flight")
	}
}

func (s *ManifestRescanScheduler) rescanOne(ctx context.Context, componentID, lastRunID int64) {
	// Replay the previous SBOM as a fresh run with trigger=rescan. lastRunID was read
	// when the sweep started, possibly long ago (the semaphore queues components), so
	// an SBOM upload may have landed since. Replay creates the run only while
	// lastRunID is still the component's newest scan, checked atomically with the
	// insert; otherwise the old SBOM would get a higher run id than the upload and
	// be published over it (#423). The upload was just scanned, so skipping loses
	// nothing; the next sweep replays it.
	rctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()

	run, err := s.scanService.Replay(rctx, componentID, lastRunID, component.TriggerRescan, "scheduler")
	if errors.Is(err, component.ErrReplaySuperseded) {
		n := s.noteSuperseded(componentID, true)
		ev := log.Info()
		if n > 1 {
			ev = log.Warn()
		}
		ev.Int64("component_id", componentID).Int64("run_id", lastRunID).
			Int("consecutive_sweeps", n).Bool("stuck", n > 1).
			Msg("manifest_rescan: component skipped, a newer scan superseded the sweep's snapshot")
		return
	}
	if err != nil {
		log.Warn().Err(err).Int64("component_id", componentID).Int64("run_id", lastRunID).Msg("manifest_rescan: replay")
		return
	}
	s.noteSuperseded(componentID, false)
	if err := s.scanService.Run(rctx, run.ID); err != nil {
		log.Warn().Err(err).Int64("run_id", run.ID).Msg("manifest_rescan: run")
	}
}

// noteSuperseded records whether componentID's replay was superseded in this
// sweep and returns the number of consecutive superseded sweeps (0 after a
// replay that went through).
func (s *ManifestRescanScheduler) noteSuperseded(componentID int64, superseded bool) int {
	s.supersededMu.Lock()
	defer s.supersededMu.Unlock()
	if !superseded {
		delete(s.superseded, componentID)
		return 0
	}
	s.superseded[componentID]++
	return s.superseded[componentID]
}
