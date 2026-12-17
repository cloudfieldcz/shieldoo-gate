package pypi_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/pypi"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/license"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/cloudfieldcz/shieldoo-gate/internal/sbom"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

const flaggedID = "pypi:flagged:1.0.0:flagged-1.0.0.tar.gz"

type sharedPyPI struct {
	adapter *pypi.PyPIAdapter
	db      *config.GateDB
	sbom    sbom.Storage
	projA   *project.Project
	projB   *project.Project
}

type sharedPyPIOpts struct {
	scanFn        func(context.Context, scanner.Artifact) (scanner.ScanResult, error)
	scannerName   string // default guarddog
	mode          policy.PolicyMode
	required      bool
	globalBlocked []string
	bBlocked      *string // project B override license policy block list
	allowA        bool    // project A holds an ALLOW override
}

func setupSharedPyPI(t *testing.T, o sharedPyPIOpts) *sharedPyPI {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	blobs, err := local.NewLocalCacheStore(t.TempDir(), 1)
	require.NoError(t, err)
	store := sbom.NewStorage(db, blobs, "")

	name := o.scannerName
	if name == "" {
		name = "guarddog"
	}
	sc := &pypiTestScanner{name: name, ecosystems: []scanner.Ecosystem{scanner.EcosystemPyPI}, scanFn: o.scanFn}
	var opts []scanner.EngineOption
	cfg := policy.EngineConfig{BlockIfVerdict: scanner.VerdictMalicious, QuarantineIfVerdict: scanner.VerdictSuspicious, MinimumConfidence: 0.7, Mode: o.mode}
	if o.required {
		crit := map[string]scanner.Criticality{"guarddog": scanner.CriticalityRequired}
		opts = append(opts, scanner.WithRetry(1, time.Millisecond), scanner.WithCriticality(crit))
		cfg.OnScanError = policy.ScanErrorModeQuarantine
		cfg.ScannerCriticality = crit
	}
	scanEngine := scanner.NewEngine([]scanner.Scanner{sc}, time.Second, 0, opts...)
	resolver := license.NewResolver(db, license.ResolverConfig{Global: license.Policy{Blocked: o.globalBlocked, Source: "global"}})
	eng := policy.NewEngine(cfg, db, policy.WithLicenseEvaluator(license.NewEvaluator(), resolver, store, license.ActionAllow))

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("flagged sdist bytes"))
	}))
	t.Cleanup(upstream.Close)
	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)
	a := pypi.NewPyPIAdapter(db, cacheStore, scanEngine, eng, config.UpstreamSet{Default: upstream.URL}, config.TagMutabilityConfig{})
	a.SetFilesHost(upstream.URL)

	now := time.Now().UTC()
	mk := func(label string, blocked *string) *project.Project {
		res, err := db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
			VALUES (?, '', '', ?, 'test', 1)`, label, now)
		require.NoError(t, err)
		id, _ := res.LastInsertId()
		if blocked != nil {
			_, err = db.Exec(`INSERT INTO project_license_policy
				(project_id, mode, blocked_json, warned_json, allowed_json, unknown_action, updated_at, updated_by)
				VALUES (?, 'override', ?, '[]', '[]', 'allow', ?, 'test')`, id, *blocked, now)
			require.NoError(t, err)
		}
		return &project.Project{ID: id, Label: label}
	}
	f := &sharedPyPI{adapter: a, db: db, sbom: store, projA: mk("team-a", nil), projB: mk("team-b", o.bBlocked)}
	if o.allowA {
		_, err = db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
			VALUES ('pypi', 'flagged', '', 'package', 'allow', ?, 'accepted', 'test', ?, FALSE)`, f.projA.ID, now)
		require.NoError(t, err)
	}
	return f
}

func (f *sharedPyPI) get(t *testing.T, p *project.Project) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, flaggedPath, nil)
	req = req.WithContext(project.WithContext(req.Context(), p))
	w := httptest.NewRecorder()
	f.adapter.ServeHTTP(w, req)
	return w.Code
}

func (f *sharedPyPI) row(t *testing.T) (string, string, bool) {
	t.Helper()
	var status, reason string
	var due *time.Time
	require.NoError(t, f.db.QueryRow(`SELECT status, COALESCE(quarantine_reason, ''), rescan_due_at FROM artifact_status WHERE artifact_id = ?`, flaggedID).Scan(&status, &reason, &due))
	return status, reason, due != nil
}

func gplClean(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
	return scanner.ScanResult{ScannerID: "guarddog", Verdict: scanner.VerdictClean, Confidence: 1, Licenses: []string{"GPL-3.0-only"}}, nil
}

// TestPyPIAdapter_StrictProjectLicense_DoesNotBlockOtherProjects pins I-A for
// a package adapter: B's strict license policy blocks only B.
func TestPyPIAdapter_StrictProjectLicense_DoesNotBlockOtherProjects(t *testing.T) {
	blocked := `["GPL-3.0-only"]`
	f := setupSharedPyPI(t, sharedPyPIOpts{scanFn: gplClean, bBlocked: &blocked})

	assert.Equal(t, http.StatusForbidden, f.get(t, f.projB))
	status, _, _ := f.row(t)
	assert.Equal(t, string(model.StatusClean), status, "B's project policy must not quarantine the shared row")
	require.NoError(t, f.sbom.WriteLicensesOnly(context.Background(), flaggedID, []string{"GPL-3.0-only"}, "test"))
	assert.Equal(t, http.StatusOK, f.get(t, f.projA))
	assert.Equal(t, http.StatusOK, f.get(t, f.projA), "cache hit")
	assert.Equal(t, http.StatusForbidden, f.get(t, f.projB), "B stays blocked on a cache hit")
}

// TestPyPIAdapter_RequiredScannerOutage_OverridePullStoresPendingScan pins
// I-B: an override pull during a scanner outage must not store a quarantine.
func TestPyPIAdapter_RequiredScannerOutage_OverridePullStoresPendingScan(t *testing.T) {
	f := setupSharedPyPI(t, sharedPyPIOpts{
		required: true, allowA: true,
		scanFn: func(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{}, scanner.NewScanError(scanner.ErrKindRetryable, errors.New("bridge down"))
		},
	})
	assert.Equal(t, http.StatusOK, f.get(t, f.projA), "A's override bypasses the outage")
	status, reason, due := f.row(t)
	assert.Equal(t, string(model.StatusPendingScan), status)
	assert.Equal(t, model.ScanUnavailableReason, reason)
	assert.True(t, due, "rescan_due_at must be set")
	assert.Equal(t, http.StatusServiceUnavailable, f.get(t, f.projB), "an unscanned artifact is not served to B; 503 = retry, not a block (#395)")
}

// TestPyPIAdapter_HardQuarantine_CacheMissWithAllow_Returns403 pins I1.
func TestPyPIAdapter_HardQuarantine_CacheMissWithAllow_Returns403(t *testing.T) {
	f := setupSharedPyPI(t, sharedPyPIOpts{scanFn: gplClean, allowA: true})
	now := time.Now().UTC()
	_, err := f.db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES (?, 'pypi', 'flagged', '1.0.0', '', '', 0, ?, ?, '')`, flaggedID, now, now)
	require.NoError(t, err)
	_, err = f.db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES (?, 'QUARANTINED', 'manual quarantine via API', ?)`, flaggedID, now)
	require.NoError(t, err)

	assert.Equal(t, http.StatusForbidden, f.get(t, f.projA))
	status, reason, _ := f.row(t)
	assert.Equal(t, string(model.StatusQuarantined), status)
	assert.Equal(t, "manual quarantine via API", reason)
}

// TestPyPIAdapter_ThreatFeedFirstFetch_AllowOverride_Returns403 pins security
// invariant 1 on a first fetch: no artifact_status row exists yet, so only the
// policy result can stop a project ALLOW override from serving a hard verdict.
func TestPyPIAdapter_ThreatFeedFirstFetch_AllowOverride_Returns403(t *testing.T) {
	f := setupSharedPyPI(t, sharedPyPIOpts{
		scannerName: "builtin-threat-feed", allowA: true,
		scanFn: func(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{ScannerID: "builtin-threat-feed", Verdict: scanner.VerdictMalicious, Confidence: 1}, nil
		},
	})
	assert.Equal(t, http.StatusForbidden, f.get(t, f.projA), "the ALLOW override must not serve a threat-feed hit")
	status, reason, _ := f.row(t)
	assert.Equal(t, string(model.StatusQuarantined), status)
	assert.True(t, model.IsHardQuarantine(reason), reason)

	var served int
	require.NoError(t, f.db.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE event_type = ? AND artifact_id = ?`,
		string(model.EventServedUnderOverride), flaggedID).Scan(&served))
	assert.Zero(t, served, "no SERVED_UNDER_OVERRIDE row for a refused request")
	assert.Equal(t, http.StatusForbidden, f.get(t, f.projA), "second fetch stays blocked")
}

// TestPyPIAdapter_HardQuarantineClasses_FirstFetchWithAllow_Returns403 pins
// every hard quarantine class on a cache miss: a project ALLOW override never
// fetches and serves the artifact again.
func TestPyPIAdapter_HardQuarantineClasses_FirstFetchWithAllow_Returns403(t *testing.T) {
	for name, reason := range map[string]string{
		"integrity":      model.HardQuarantinePrefixIntegrity + ": cached file SHA256 mismatch",
		"tag mutability": model.HardQuarantinePrefixTagMutability + ": upstream digest changed",
		"sandbox":        model.HardQuarantinePrefixSandbox + ": wrote to ~/.ssh",
		"manual":         model.HardQuarantinePrefixManual + " via API",
		"threat feed":    model.HardQuarantinePrefixThreatFeed + " verdict MALICIOUS meets block threshold",
		"unknown":        "verdict MALICIOUS meets block threshold",
		"empty":          "",
	} {
		t.Run(name, func(t *testing.T) {
			f := setupSharedPyPI(t, sharedPyPIOpts{scanFn: gplClean, allowA: true})
			now := time.Now().UTC()
			_, err := f.db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
				VALUES (?, 'pypi', 'flagged', '1.0.0', '', '', 0, ?, ?, '')`, flaggedID, now, now)
			require.NoError(t, err)
			_, err = f.db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES (?, 'QUARANTINED', ?, ?)`, flaggedID, reason, now)
			require.NoError(t, err)

			assert.Equal(t, http.StatusForbidden, f.get(t, f.projA))
			status, got, _ := f.row(t)
			assert.Equal(t, string(model.StatusQuarantined), status)
			assert.Equal(t, reason, got, "a later scan must not overwrite a hard quarantine")
		})
	}
}

// TestPyPIAdapter_ScanPendingCacheHit_DenyReturns403AndAuditsReason pins the
// #395 review fixes: a project DENY override on a scan-pending cached row is a
// block (403, not 503), and the BLOCKED audit reason tells a scan-pending
// refusal from a quarantine refusal.
func TestPyPIAdapter_ScanPendingCacheHit_DenyReturns403AndAuditsReason(t *testing.T) {
	f := setupSharedPyPI(t, sharedPyPIOpts{
		required: true, allowA: true,
		scanFn: func(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{}, scanner.NewScanError(scanner.ErrKindRetryable, errors.New("bridge down"))
		},
	})
	require.Equal(t, http.StatusOK, f.get(t, f.projA), "A's override caches the unscanned artifact")
	require.Equal(t, http.StatusServiceUnavailable, f.get(t, f.projB))

	_, err := f.db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('pypi', 'flagged', '', 'package', 'deny', ?, 'banned', 'test', ?, FALSE)`, f.projB.ID, time.Now().UTC())
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, f.get(t, f.projB), "a DENY override is a block, not a retry")

	reasons := map[string]int{}
	rows, err := f.db.Query(`SELECT reason FROM audit_log WHERE event_type = ? AND artifact_id = ? AND project_id = ?`,
		string(model.EventBlocked), flaggedID, f.projB.ID)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var r string
		require.NoError(t, rows.Scan(&r))
		reasons[r]++
	}
	assert.Equal(t, map[string]int{"scan pending (cached)": 1, "quarantined (cached)": 1}, reasons)
}

type sbomCapture struct {
	mu  sync.Mutex
	ids []string
}

func (c *sbomCapture) Write(_ context.Context, artifactID, _ string, _ []byte, _ []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ids = append(c.ids, artifactID)
	return nil
}

func (c *sbomCapture) written() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.ids...)
}

// TestPyPIAdapter_AllowWithWarning_PersistsSBOM pins that the
// allow-with-warning path stores license metadata like the allow path: the
// cache-hit license gates read it, and a soft license quarantine without it
// blocks every project without an override.
func TestPyPIAdapter_AllowWithWarning_PersistsSBOM(t *testing.T) {
	w := &sbomCapture{}
	adapter.SetSBOMWriter(w)
	t.Cleanup(func() { adapter.SetSBOMWriter(nil) })
	f := setupSharedPyPI(t, sharedPyPIOpts{
		scannerName: "trivy", mode: policy.PolicyModePermissive,
		scanFn: func(_ context.Context, _ scanner.Artifact) (scanner.ScanResult, error) {
			return scanner.ScanResult{ScannerID: "trivy", Verdict: scanner.VerdictSuspicious, Confidence: 1,
				Findings:    []scanner.Finding{{Severity: scanner.SeverityMedium, Description: "medium"}},
				SBOMContent: []byte(`{"bomFormat":"CycloneDX"}`), SBOMFormat: "cyclonedx-json", Licenses: []string{"MIT"}}, nil
		},
	})
	require.Equal(t, http.StatusOK, f.get(t, f.projA))
	require.Eventually(t, func() bool { return len(w.written()) == 1 }, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{flaggedID}, w.written())
}
