package notification

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// Mailer delivers one plain-text message. Implemented by alert.SMTPTransport.
type Mailer interface {
	Send(ctx context.Context, to []string, subject, body string) error
}

// AuditWriter is the audit_log sink. Implemented by auth.AuditWriter.
type AuditWriter interface {
	WriteVulnEvent(ctx context.Context, entry model.AuditEntry) error
}

// DefaultLookback bounds how far back the notifier looks for unhandled runs. It only
// matters after a long outage; the idempotency marker does the real de-duplication.
const DefaultLookback = 7 * 24 * time.Hour

// cleanupTimeout bounds the bookkeeping that must still happen after the cycle context
// is cancelled (claim release, audit row after a delivered mail).
const cleanupTimeout = 5 * time.Second

// CriticalNotifierConfig configures the notifier.
type CriticalNotifierConfig struct {
	// UIBaseURL is the admin UI origin used for links, e.g. https://gate.example.com.
	UIBaseURL string
	// Lookback bounds the pending-run query; zero means DefaultLookback.
	Lookback time.Duration
}

// CriticalItem is one new CRITICAL finding in a notification.
type CriticalItem struct {
	ComponentID  int64
	Component    string
	Package      string
	Version      string
	CVE          string
	FixedVersion string
}

// CriticalNotifier mails each project's recipients about new CRITICAL findings from
// scheduled rescans: one message per project per cycle.
type CriticalNotifier struct {
	cfg        CriticalNotifierConfig
	db         *config.GateDB
	store      *component.Store
	recipients *RecipientStore
	mailer     Mailer
	audit      AuditWriter
	// claimFn replaces claim in notifyProject; nil means claim. Test seam only.
	claimFn func(ctx context.Context, runID int64) (bool, error)
}

// NewCriticalNotifier constructs a CriticalNotifier.
func NewCriticalNotifier(cfg CriticalNotifierConfig, db *config.GateDB, store *component.Store, recipients *RecipientStore, mailer Mailer, audit AuditWriter) *CriticalNotifier {
	if cfg.Lookback <= 0 {
		cfg.Lookback = DefaultLookback
	}
	cfg.UIBaseURL = strings.TrimRight(cfg.UIBaseURL, "/")
	return &CriticalNotifier{cfg: cfg, db: db, store: store, recipients: recipients, mailer: mailer, audit: audit}
}

type pendingRun struct {
	RunID         int64  `db:"run_id"`
	ComponentID   int64  `db:"component_id"`
	ComponentName string `db:"component_name"`
	ProjectID     int64  `db:"project_id"`
	ProjectLabel  string `db:"project_label"`
}

// RunCycle handles every finished scheduled rescan with new CRITICAL findings that has
// not been handled yet. Each run is claimed before mailing, so a restart or a second
// call never mails it again; a failed send releases the claim for the next cycle.
// Returns the joined per-project errors.
func (n *CriticalNotifier) RunCycle(ctx context.Context) error {
	runs, err := n.pendingRuns(ctx)
	if err != nil {
		return err
	}

	byProject := map[int64][]pendingRun{}
	var order []int64
	for _, r := range runs {
		if _, ok := byProject[r.ProjectID]; !ok {
			order = append(order, r.ProjectID)
		}
		byProject[r.ProjectID] = append(byProject[r.ProjectID], r)
	}

	var errs []error
	for _, pid := range order {
		if err := n.notifyProject(ctx, byProject[pid]); err != nil {
			log.Error().Err(err).Int64("project_id", pid).Msg("notification: new-critical notification failed, retrying next cycle")
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// MarkPendingHandled claims every pending run without sending anything. It runs after
// each rescan sweep while delivery is disabled, so turning delivery on later does not
// mail findings from the time it was off. Returns the number of runs marked.
func (n *CriticalNotifier) MarkPendingHandled(ctx context.Context) (int, error) {
	runs, err := n.pendingRuns(ctx)
	if err != nil {
		return 0, err
	}
	marked := 0
	for _, r := range runs {
		ok, err := n.claim(ctx, r.RunID)
		if err != nil {
			return marked, err
		}
		if ok {
			marked++
		}
	}
	return marked, nil
}

func (n *CriticalNotifier) pendingRuns(ctx context.Context) ([]pendingRun, error) {
	var runs []pendingRun
	if err := n.db.SelectContext(ctx, &runs,
		`SELECT sr.id AS run_id, c.id AS component_id, c.name AS component_name,
		        p.id AS project_id, p.label AS project_label
		   FROM scan_runs sr
		   JOIN components c ON c.id = sr.component_id
		   JOIN projects p ON p.id = c.project_id
		  WHERE sr.trigger = 'rescan' AND sr.status = 'done' AND sr.new_critical_count > 0
		    AND p.enabled = TRUE
		    AND sr.started_at > ?
		    AND NOT EXISTS (SELECT 1 FROM scan_run_notifications n WHERE n.scan_run_id = sr.id)
		  ORDER BY p.id, sr.id`,
		time.Now().UTC().Add(-n.cfg.Lookback)); err != nil {
		return nil, fmt.Errorf("notification: selecting pending runs: %w", err)
	}
	return runs, nil
}

func (n *CriticalNotifier) notifyProject(ctx context.Context, runs []pendingRun) error {
	projectID, label := runs[0].ProjectID, runs[0].ProjectLabel

	claim := n.claim
	if n.claimFn != nil {
		claim = n.claimFn
	}
	claimed := make([]pendingRun, 0, len(runs))
	for _, r := range runs {
		ok, err := claim(ctx, r.RunID)
		if err != nil {
			// The INSERT may have committed even though the call failed: lib/pq cancels
			// asynchronously, so a cancellation can arrive after the server's commit.
			// Release r too, or the run stays claimed and is never mailed. If the row is
			// not there, the DELETE does nothing.
			n.release(ctx, append(claimed, r))
			return err
		}
		if ok {
			claimed = append(claimed, r)
		}
	}
	if len(claimed) == 0 {
		return nil // another replica got there first
	}

	to, err := n.recipients.List(ctx, projectID)
	if err != nil {
		n.release(ctx, claimed)
		return err
	}
	if len(to) == 0 {
		return nil // handled: nobody to tell, and adding recipients later must not replay it
	}

	var items []CriticalItem
	var runIDs, componentIDs []int64
	for _, r := range claimed {
		found, err := n.newCriticals(ctx, r)
		if err != nil {
			n.release(ctx, claimed)
			return err
		}
		if len(found) == 0 {
			continue
		}
		items = append(items, found...)
		runIDs = append(runIDs, r.RunID)
		componentIDs = append(componentIDs, r.ComponentID)
	}
	if len(items) == 0 {
		return nil // everything new got ignored in the meantime
	}

	subject, body := FormatCriticalMessage(label, projectID, items, n.cfg.UIBaseURL)
	if err := n.mailer.Send(ctx, to, subject, body); err != nil {
		n.release(ctx, claimed)
		return fmt.Errorf("notification: mailing project %d: %w", projectID, err)
	}

	meta, _ := json.Marshal(map[string]any{
		"recipient_count": len(to),
		"finding_count":   len(items),
		"scan_run_ids":    runIDs,
		"component_ids":   componentIDs,
	})
	if n.audit != nil {
		// The mail is delivered; record it even if shutdown cancelled the cycle meanwhile.
		auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		if err := n.audit.WriteVulnEvent(auditCtx, model.AuditEntry{
			EventType:    model.EventVulnNotificationSent,
			ProjectID:    &projectID,
			Reason:       fmt.Sprintf("mailed %d new CRITICAL finding(s) to %d recipient(s)", len(items), len(to)),
			MetadataJSON: string(meta),
		}); err != nil {
			// The mail is out; releasing the claim would send it twice.
			log.Error().Err(err).Int64("project_id", projectID).Msg("notification: audit write failed after send")
		}
	}
	log.Info().Int64("project_id", projectID).Int("findings", len(items)).Int("recipients", len(to)).
		Msg("notification: new-critical notification sent")
	return nil
}

// claim marks a run handled. False means someone else already did; a concurrent claim
// from another replica hits the conflict clause, not an error. ON CONFLICT DO NOTHING
// works on SQLite and PostgreSQL alike (same pattern as migrations 018 and 042).
func (n *CriticalNotifier) claim(ctx context.Context, runID int64) (bool, error) {
	res, err := n.db.ExecContext(ctx,
		`INSERT INTO scan_run_notifications (scan_run_id, handled_at) VALUES (?, ?)
		 ON CONFLICT (scan_run_id) DO NOTHING`,
		runID, time.Now().UTC())
	if err != nil {
		return false, fmt.Errorf("notification: claiming run %d: %w", runID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("notification: claiming run %d: %w", runID, err)
	}
	return affected == 1, nil
}

// release deletes the claims so the next cycle retries the runs. It runs on a context
// detached from the caller's cancellation: a send aborted by shutdown (context.Canceled)
// must still free its claims, or the runs would never be mailed.
func (n *CriticalNotifier) release(ctx context.Context, runs []pendingRun) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	for _, r := range runs {
		if _, err := n.db.ExecContext(ctx, `DELETE FROM scan_run_notifications WHERE scan_run_id = ?`, r.RunID); err != nil {
			log.Warn().Err(err).Int64("run_id", r.RunID).Msg("notification: releasing claim")
		}
	}
}

// newCriticals recomputes the run's delta and drops findings covered by an ignore that
// is active now, so an ignore created after the scan still prevents the mail.
func (n *CriticalNotifier) newCriticals(ctx context.Context, r pendingRun) ([]CriticalItem, error) {
	current, err := n.store.FindingsByRun(ctx, r.RunID)
	if err != nil {
		return nil, fmt.Errorf("notification: findings of run %d: %w", r.RunID, err)
	}
	var previous []*component.ScanFinding
	prev, err := n.store.FindPreviousSuccessfulRun(ctx, r.ComponentID, r.RunID)
	switch {
	case err == nil:
		if previous, err = n.store.FindingsByRun(ctx, prev.ID); err != nil {
			return nil, fmt.Errorf("notification: findings of run %d: %w", prev.ID, err)
		}
	case errors.Is(err, sql.ErrNoRows):
	default:
		return nil, fmt.Errorf("notification: previous run of %d: %w", r.RunID, err)
	}
	ignores, err := n.store.FindActiveIgnoresForRun(ctx, r.RunID)
	if err != nil {
		return nil, fmt.Errorf("notification: ignores of run %d: %w", r.RunID, err)
	}

	var out []CriticalItem
	for _, f := range component.ComputeDelta(current, previous).NewCritical {
		if _, ok := ignores[component.IgnoreKey{CVEID: f.CVEID, PackageName: f.PackageName, PackageVersion: f.PackageVersion}]; ok {
			continue
		}
		if _, ok := ignores[component.IgnoreKey{CVEID: f.CVEID, PackageName: f.PackageName}]; ok {
			continue
		}
		out = append(out, CriticalItem{
			ComponentID:  r.ComponentID,
			Component:    r.ComponentName,
			Package:      f.PackageName,
			Version:      f.PackageVersion,
			CVE:          f.CVEID,
			FixedVersion: f.FixedVersion,
		})
	}
	return out, nil
}

// FormatCriticalMessage renders the subject and plain-text body for one project.
// Items are grouped by component; package names come from uploaded SBOMs and are
// rendered as plain text only.
func FormatCriticalMessage(projectLabel string, projectID int64, items []CriticalItem, uiBaseURL string) (subject, body string) {
	base := strings.TrimRight(uiBaseURL, "/")
	noun := "vulnerabilities"
	if len(items) == 1 {
		noun = "vulnerability"
	}
	subject = fmt.Sprintf("[Shieldoo Gate] %d new CRITICAL %s in project %s", len(items), noun, projectLabel)

	sorted := append([]CriticalItem(nil), items...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Component != sorted[j].Component {
			return sorted[i].Component < sorted[j].Component
		}
		if sorted[i].Package != sorted[j].Package {
			return sorted[i].Package < sorted[j].Package
		}
		return sorted[i].CVE < sorted[j].CVE
	})

	var b strings.Builder
	fmt.Fprintf(&b, "The scheduled rescan found %d new CRITICAL %s in project %s.\n", len(items), noun, projectLabel)
	b.WriteString("Ignored CVEs are not included.\n")
	lastComponent := int64(-1)
	for _, it := range sorted {
		if it.ComponentID != lastComponent {
			lastComponent = it.ComponentID
			fmt.Fprintf(&b, "\nComponent: %s\n", it.Component)
			fmt.Fprintf(&b, "  %s/vulnerabilities/components/%d\n", base, it.ComponentID)
		}
		fmt.Fprintf(&b, "  - %s  %s %s", it.CVE, it.Package, it.Version)
		if it.FixedVersion != "" {
			fmt.Fprintf(&b, "  (fixed in %s)", it.FixedVersion)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "\nProject and recipient settings: %s/projects/%d\n", base, projectID)
	return subject, b.String()
}
