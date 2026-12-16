package scheduler

import (
	"context"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/rs/zerolog/log"
)

// IgnoreExpiryConfig controls the expiry watcher.
type IgnoreExpiryConfig struct {
	Interval time.Duration // default 1h
}

// AuditWriter is the contract schedulers use to emit vuln audit events.
type AuditWriter interface {
	WriteVulnEvent(ctx context.Context, e model.AuditEntry) error
}

// IgnoreExpiryWatcher sweeps cve_ignores hourly and revokes every ignore that crossed
// expires_at (component.IgnoreService.ExpireDue: revoke, clear suppression on the latest
// run, one ignore_expired audit row). Suppression itself never waits for the sweep:
// every active-ignore query already excludes expired rows (component.ActiveIgnorePredicate).
type IgnoreExpiryWatcher struct {
	cfg    IgnoreExpiryConfig
	ignore component.IgnoreService
	stop   chan struct{}
	doneC  chan struct{}
}

// NewIgnoreExpiryWatcher constructs the watcher.
func NewIgnoreExpiryWatcher(cfg IgnoreExpiryConfig, ignore component.IgnoreService) *IgnoreExpiryWatcher {
	if cfg.Interval <= 0 {
		cfg.Interval = time.Hour
	}
	return &IgnoreExpiryWatcher{
		cfg:    cfg,
		ignore: ignore,
		stop:   make(chan struct{}),
		doneC:  make(chan struct{}),
	}
}

// Start runs the loop.
func (w *IgnoreExpiryWatcher) Start(ctx context.Context) {
	go func() {
		defer close(w.doneC)
		t := time.NewTicker(w.cfg.Interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-w.stop:
				return
			case <-t.C:
				w.RunOnce(ctx)
			}
		}
	}()
}

// Stop signals the loop to exit.
func (w *IgnoreExpiryWatcher) Stop() {
	select {
	case <-w.stop:
		return
	default:
		close(w.stop)
	}
	<-w.doneC
}

// RunOnce performs a single expiry sweep.
func (w *IgnoreExpiryWatcher) RunOnce(ctx context.Context) {
	n, err := w.ignore.ExpireDue(ctx, time.Now().UTC())
	if err != nil {
		log.Warn().Err(err).Int("expired", n).Msg("ignore_expiry: sweep")
		return
	}
	if n > 0 {
		log.Info().Int("expired", n).Msg("ignore_expiry: revoked expired CVE ignores")
	}
}
