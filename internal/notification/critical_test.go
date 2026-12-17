package notification

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

type sentMail struct {
	To      []string
	Subject string
	Body    string
}

type fakeMailer struct {
	mu   sync.Mutex
	sent []sentMail
	err  error
	// onSend, when set, runs before delivery; a non-nil return fails the send.
	onSend func(ctx context.Context) error
}

func (m *fakeMailer) Send(ctx context.Context, to []string, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.onSend != nil {
		if err := m.onSend(ctx); err != nil {
			return err
		}
	}
	if m.err != nil {
		return m.err
	}
	m.sent = append(m.sent, sentMail{To: append([]string(nil), to...), Subject: subject, Body: body})
	return nil
}

type fakeAudit struct {
	mu      sync.Mutex
	entries []model.AuditEntry
	ctxErrs []error
}

func (a *fakeAudit) WriteVulnEvent(ctx context.Context, e model.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, e)
	a.ctxErrs = append(a.ctxErrs, ctx.Err())
	return nil
}

type finding struct {
	CVE, Pkg, Version, Severity string
}

func seedProject(t *testing.T, db *config.GateDB, label string) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO projects (label, created_at, created_via) VALUES (?, CURRENT_TIMESTAMP, 'api')`, label)
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

func seedComponent(t *testing.T, db *config.GateDB, projectID int64, name string) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (?, ?, 'pypi', 1)`, projectID, name)
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

// seedRun inserts a finished run with its findings. newCritical is what DeltaEvaluator
// would have persisted.
func seedRun(t *testing.T, db *config.GateDB, componentID int64, trigger string, newCritical int, fs ...finding) int64 {
	t.Helper()
	res, err := db.Exec(
		`INSERT INTO scan_runs
		   (component_id, trigger, status, sbom_blob_path, sbom_size_bytes, sbom_format, sbom_sha256,
		    started_at, finished_at, scanner_status, new_critical_count)
		 VALUES (?, ?, 'done', 'sboms/x.json', 0, 'cyclonedx-json', '',
		         CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'ok', ?)`, componentID, trigger, newCritical)
	require.NoError(t, err)
	runID, err := res.LastInsertId()
	require.NoError(t, err)
	for _, f := range fs {
		_, err := db.Exec(
			`INSERT INTO scan_findings
			   (scan_run_id, component_id, cve_id, package_name, package_version, ecosystem,
			    severity, fixed_version, detected_by, is_suppressed)
			 VALUES (?, ?, ?, ?, ?, 'pypi', ?, '9.9.9', '["osv"]', 0)`,
			runID, componentID, f.CVE, f.Pkg, f.Version, f.Severity)
		require.NoError(t, err)
	}
	return runID
}

type harness struct {
	db     *config.GateDB
	mailer *fakeMailer
	audit  *fakeAudit
	rcpt   *RecipientStore
	n      *CriticalNotifier
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	db := newTestDB(t)
	h := &harness{db: db, mailer: &fakeMailer{}, audit: &fakeAudit{}, rcpt: NewRecipientStore(db)}
	h.n = NewCriticalNotifier(CriticalNotifierConfig{UIBaseURL: "https://gate.example.com/"},
		db, component.NewStore(db), h.rcpt, h.mailer, h.audit)
	return h
}

func (h *harness) setRecipients(t *testing.T, projectID int64, emails ...string) {
	t.Helper()
	_, _, err := h.rcpt.Replace(context.Background(), projectID, emails, "admin@example.com")
	require.NoError(t, err)
}

func TestCriticalNotifier_RunCycle_NewCritical_SendsOneMailPerProject(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com", "dev@example.com")

	api := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, api, "upload", 0, finding{"CVE-2026-0001", "requests", "2.0.0", "HIGH"})
	seedRun(t, h.db, api, "rescan", 1,
		finding{"CVE-2026-0001", "requests", "2.0.0", "HIGH"},
		finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})
	web := seedComponent(t, h.db, p, "web")
	seedRun(t, h.db, web, "upload", 0)
	webRun := seedRun(t, h.db, web, "rescan", 1, finding{"CVE-2026-2222", "jinja2", "3.0.0", "CRITICAL"})

	require.NoError(t, h.n.RunCycle(ctx))

	require.Len(t, h.mailer.sent, 1, "one message for the project, not one per component")
	m := h.mailer.sent[0]
	assert.Equal(t, []string{"dev@example.com", "ops@example.com"}, m.To)
	assert.Contains(t, m.Subject, "2 new CRITICAL")
	assert.Contains(t, m.Subject, "shop")
	for _, want := range []string{"api", "urllib3", "1.26.0", "CVE-2026-1111", "web", "jinja2", "CVE-2026-2222",
		"https://gate.example.com/vulnerabilities/components/", "fixed in 9.9.9"} {
		assert.Contains(t, m.Body, want)
	}
	assert.NotContains(t, m.Body, "CVE-2026-0001", "HIGH findings are not part of the notification")
	assert.NotContains(t, m.Body, "gate.example.com//", "base URL trailing slash must not double up")

	require.Len(t, h.audit.entries, 1)
	e := h.audit.entries[0]
	assert.Equal(t, model.EventVulnNotificationSent, e.EventType)
	require.NotNil(t, e.ProjectID)
	assert.Equal(t, p, *e.ProjectID)
	assert.NotContains(t, e.Reason+e.MetadataJSON, "@example.com", "recipient addresses stay out of the audit log")
	var meta map[string]any
	require.NoError(t, json.Unmarshal([]byte(e.MetadataJSON), &meta))
	assert.EqualValues(t, 2, meta["recipient_count"])
	assert.EqualValues(t, 2, meta["finding_count"])
	assert.Contains(t, meta["scan_run_ids"], float64(webRun))
}

func TestCriticalNotifier_RunCycle_Twice_SendsOnce(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})

	require.NoError(t, h.n.RunCycle(ctx))
	// A restart builds a fresh notifier over the same DB.
	again := NewCriticalNotifier(CriticalNotifierConfig{UIBaseURL: "https://gate.example.com"},
		h.db, component.NewStore(h.db), h.rcpt, h.mailer, h.audit)
	require.NoError(t, again.RunCycle(ctx))

	assert.Len(t, h.mailer.sent, 1)
	assert.Len(t, h.audit.entries, 1)
}

func TestCriticalNotifier_RunCycle_NoRecipients_SendsNothingAndDoesNotReplayLater(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := seedProject(t, h.db, "shop")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})

	require.NoError(t, h.n.RunCycle(ctx))
	assert.Empty(t, h.mailer.sent)

	// Adding recipients later must not mail findings from an already-handled cycle.
	h.setRecipients(t, p, "ops@example.com")
	require.NoError(t, h.n.RunCycle(ctx))
	assert.Empty(t, h.mailer.sent)
	assert.Empty(t, h.audit.entries)
}

func TestCriticalNotifier_RunCycle_NothingNew_SendsNothing(t *testing.T) {
	h := newHarness(t)
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	f := finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"}
	seedRun(t, h.db, c, "upload", 1, f)
	seedRun(t, h.db, c, "rescan", 0, f)

	require.NoError(t, h.n.RunCycle(context.Background()))
	assert.Empty(t, h.mailer.sent)
}

func TestCriticalNotifier_RunCycle_ActiveIgnore_SendsNothing(t *testing.T) {
	h := newHarness(t)
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})
	// Ignore created after the run finished: the finding row is not flagged suppressed,
	// so the notifier has to consult cve_ignores itself.
	_, err := h.db.Exec(`INSERT INTO cve_ignores (component_id, cve_id, package_name, reason, created_by_email)
	                     VALUES (?, 'CVE-2026-1111', 'urllib3', 'not reachable', 'ops@example.com')`, c)
	require.NoError(t, err)

	require.NoError(t, h.n.RunCycle(context.Background()))
	assert.Empty(t, h.mailer.sent)
	assert.Empty(t, h.audit.entries)
}

// An ignore past expires_at must not suppress the mail even before the hourly expiry
// sweep has revoked it.
func TestCriticalNotifier_RunCycle_ExpiredIgnore_StillSends(t *testing.T) {
	h := newHarness(t)
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})
	_, err := h.db.Exec(`INSERT INTO cve_ignores (component_id, cve_id, package_name, reason, created_by_email, expires_at)
	                     VALUES (?, 'CVE-2026-1111', 'urllib3', 'temporary', 'ops@example.com', ?)`,
		c, time.Now().UTC().Add(-time.Minute))
	require.NoError(t, err)

	require.NoError(t, h.n.RunCycle(context.Background()))
	assert.Len(t, h.mailer.sent, 1)
}

func TestCriticalNotifier_RunCycle_RevokedIgnore_StillSends(t *testing.T) {
	h := newHarness(t)
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})
	_, err := h.db.Exec(`INSERT INTO cve_ignores (component_id, cve_id, package_name, reason, created_by_email, revoked_at)
	                     VALUES (?, 'CVE-2026-1111', 'urllib3', 'old', 'ops@example.com', CURRENT_TIMESTAMP)`, c)
	require.NoError(t, err)

	require.NoError(t, h.n.RunCycle(context.Background()))
	assert.Len(t, h.mailer.sent, 1)
}

func TestCriticalNotifier_RunCycle_SendFailure_RetriedNextCycle(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})

	h.mailer.err = errors.New("smtp down")
	require.Error(t, h.n.RunCycle(ctx))
	assert.Empty(t, h.audit.entries)

	h.mailer.err = nil
	require.NoError(t, h.n.RunCycle(ctx))
	assert.Len(t, h.mailer.sent, 1)
	assert.Len(t, h.audit.entries, 1)
}

func TestCriticalNotifier_RunCycle_ContextCanceledDuringSend_ReleasesClaim(t *testing.T) {
	h := newHarness(t)
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})

	// Shutdown mid-send: the cycle context is cancelled before the mail is out.
	ctx, cancel := context.WithCancel(context.Background())
	h.mailer.onSend = func(sendCtx context.Context) error {
		cancel()
		return sendCtx.Err()
	}
	require.ErrorIs(t, h.n.RunCycle(ctx), context.Canceled)
	assert.Empty(t, h.mailer.sent)

	var claims int
	require.NoError(t, h.db.Get(&claims, `SELECT COUNT(*) FROM scan_run_notifications`))
	assert.Zero(t, claims, "claim must be released even though the cycle context is cancelled")

	h.mailer.onSend = nil
	require.NoError(t, h.n.RunCycle(context.Background()))
	assert.Len(t, h.mailer.sent, 1)
}

func TestCriticalNotifier_RunCycle_ContextCanceledAfterDelivery_AuditsWithLiveContext(t *testing.T) {
	h := newHarness(t)
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})

	// Shutdown lands right after the server accepted the mail.
	ctx, cancel := context.WithCancel(context.Background())
	h.mailer.onSend = func(context.Context) error {
		cancel()
		return nil
	}
	require.NoError(t, h.n.RunCycle(ctx))
	assert.Len(t, h.mailer.sent, 1)
	require.Len(t, h.audit.entries, 1)
	assert.NoError(t, h.audit.ctxErrs[0], "audit write must not inherit the cancelled cycle context")

	h.mailer.onSend = nil
	require.NoError(t, h.n.RunCycle(context.Background()))
	assert.Len(t, h.mailer.sent, 1, "delivered run stays claimed")
}

func TestCriticalNotifier_RunCycle_UploadTrigger_NotNotified(t *testing.T) {
	h := newHarness(t)
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	seedRun(t, h.db, c, "upload", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})

	require.NoError(t, h.n.RunCycle(context.Background()))
	assert.Empty(t, h.mailer.sent)
}

func TestCriticalNotifier_RunCycle_TwoProjects_OwnRecipientsEach(t *testing.T) {
	h := newHarness(t)
	a := seedProject(t, h.db, "alpha")
	b := seedProject(t, h.db, "beta")
	h.setRecipients(t, a, "a@example.com")
	h.setRecipients(t, b, "b@example.com")
	for _, p := range []int64{a, b} {
		c := seedComponent(t, h.db, p, "svc")
		seedRun(t, h.db, c, "upload", 0)
		seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})
	}

	require.NoError(t, h.n.RunCycle(context.Background()))
	require.Len(t, h.mailer.sent, 2)
	got := map[string]string{}
	for _, m := range h.mailer.sent {
		require.Len(t, m.To, 1)
		got[m.To[0]] = m.Subject
	}
	assert.Contains(t, got["a@example.com"], "alpha")
	assert.Contains(t, got["b@example.com"], "beta")
}

func TestCriticalNotifier_RunCycle_RunOutsideLookback_Ignored(t *testing.T) {
	h := newHarness(t)
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	run := seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})
	_, err := h.db.Exec(`UPDATE scan_runs SET started_at = ? WHERE id = ?`,
		time.Now().UTC().Add(-DefaultLookback-time.Hour), run)
	require.NoError(t, err)

	require.NoError(t, h.n.RunCycle(context.Background()))
	assert.Empty(t, h.mailer.sent)
}

func TestFormatCriticalMessage_SingleFinding_SingularSubject(t *testing.T) {
	subject, body := FormatCriticalMessage("shop", 7, []CriticalItem{{
		ComponentID: 3, Component: "api", Package: "urllib3", Version: "1.26.0", CVE: "CVE-2026-1111",
	}}, "https://gate.example.com")
	assert.Equal(t, "[Shieldoo Gate] 1 new CRITICAL vulnerability in project shop", subject)
	assert.Contains(t, body, "https://gate.example.com/vulnerabilities/components/3")
	assert.Contains(t, body, "https://gate.example.com/projects/7")
	assert.NotContains(t, body, "fixed in", "no fixed version, no hint")
}

func TestCriticalNotifier_MarkPendingHandled_ThenEnable_DoesNotReplay(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})

	// Delivery disabled: the cycle only marks runs handled.
	n, err := h.n.MarkPendingHandled(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Empty(t, h.mailer.sent)

	// Operator enables delivery later: old runs are not mailed.
	require.NoError(t, h.n.RunCycle(ctx))
	assert.Empty(t, h.mailer.sent)

	// A run from after the switch is mailed.
	seedRun(t, h.db, c, "rescan", 1,
		finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"},
		finding{"CVE-2026-2222", "jinja2", "3.0.0", "CRITICAL"})
	require.NoError(t, h.n.RunCycle(ctx))
	require.Len(t, h.mailer.sent, 1)
	assert.Contains(t, h.mailer.sent[0].Body, "CVE-2026-2222")
	assert.NotContains(t, h.mailer.sent[0].Body, "CVE-2026-1111")
}

func TestCriticalNotifier_RestartWithDeliveryEnabled_StillMailsUnsentRuns(t *testing.T) {
	h := newHarness(t)
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})

	// Process restarted before the cycle ran: a fresh notifier must still send.
	fresh := NewCriticalNotifier(CriticalNotifierConfig{UIBaseURL: "https://gate.example.com"},
		h.db, component.NewStore(h.db), h.rcpt, h.mailer, h.audit)
	require.NoError(t, fresh.RunCycle(context.Background()))
	assert.Len(t, h.mailer.sent, 1)
}

func TestCriticalNotifier_Claim_AlreadyClaimed_ReturnsFalseNoError(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	p := seedProject(t, h.db, "shop")
	c := seedComponent(t, h.db, p, "api")
	run := seedRun(t, h.db, c, "rescan", 1)

	ok, err := h.n.claim(ctx, run)
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = h.n.claim(ctx, run)
	require.NoError(t, err, "a concurrent claim is not an error")
	assert.False(t, ok)
}

func TestCriticalNotifier_RunCycle_DisabledProject_NotNotified(t *testing.T) {
	h := newHarness(t)
	p := seedProject(t, h.db, "off")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})
	_, err := h.db.Exec(`UPDATE projects SET enabled = FALSE WHERE id = ?`, p)
	require.NoError(t, err)

	require.NoError(t, h.n.RunCycle(context.Background()))
	assert.Empty(t, h.mailer.sent)
}

func TestCriticalNotifier_RunCycle_ClaimFailsAfterCommit_ReleasesClaim(t *testing.T) {
	h := newHarness(t)
	p := seedProject(t, h.db, "shop")
	h.setRecipients(t, p, "ops@example.com")
	c := seedComponent(t, h.db, p, "api")
	seedRun(t, h.db, c, "upload", 0)
	seedRun(t, h.db, c, "rescan", 1, finding{"CVE-2026-1111", "urllib3", "1.26.0", "CRITICAL"})

	// Shutdown lands during the claim INSERT: the row commits on the server, but the
	// driver reports the cancellation to the caller.
	ctx, cancel := context.WithCancel(context.Background())
	h.n.claimFn = func(_ context.Context, runID int64) (bool, error) {
		_, err := h.n.claim(context.Background(), runID)
		require.NoError(t, err)
		cancel()
		return false, context.Canceled
	}
	require.ErrorIs(t, h.n.RunCycle(ctx), context.Canceled)
	assert.Empty(t, h.mailer.sent)

	var claims int
	require.NoError(t, h.db.Get(&claims, `SELECT COUNT(*) FROM scan_run_notifications`))
	assert.Zero(t, claims, "a claim whose INSERT may have committed must be released")

	h.n.claimFn = nil
	require.NoError(t, h.n.RunCycle(context.Background()))
	assert.Len(t, h.mailer.sent, 1)
}
