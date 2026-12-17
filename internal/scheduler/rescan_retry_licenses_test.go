package scheduler

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/license"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/sbom"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// A failed attempt (scanner outage, cache miss) is retried after at most
// maxRetryDelay, not after a full rescan.interval: with the default 24h an
// outage during the startup cycle would keep queued rows blocked for a day.
func TestRescanScheduler_RetryDelay_CappedAtMaxRetryDelay(t *testing.T) {
	for _, tc := range []struct {
		interval string
		want     time.Duration
	}{
		{"24h", maxRetryDelay},
		{"1h", maxRetryDelay},
		{"30s", 30 * time.Second},
	} {
		sched := NewRescanScheduler(nil, nil, nil, nil, config.RescanConfig{Enabled: true, Interval: tc.interval})
		assert.Equal(t, tc.want, sched.retryDelay(), tc.interval)
	}
}

func TestRescanScheduler_TransientScanError_RetriedSoon(t *testing.T) {
	db := setupTestDB(t)
	tmpPath := createTempFile(t)
	const id = "npm__private:pkg:1.0"
	insertTestArtifact(t, db, id, "npm__private", "pkg", "1.0", model.StatusPendingScan, nil)
	insertTestArtifact(t, db, "npm:gone:1.0", "npm", "gone", "1.0", model.StatusPendingScan, nil)

	engine := scanner.NewEngine([]scanner.Scanner{&stubScanner{shouldFail: true}}, 30*time.Second, 0)
	policyEng := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:     scanner.VerdictMalicious,
		OnScanError:        policy.ScanErrorModeQuarantine,
		ScannerCriticality: map[string]scanner.Criticality{"stub": scanner.CriticalityRequired},
	}, nil)
	sched := NewRescanScheduler(db, &stubCacheStore{paths: map[string]string{id: tmpPath}}, engine, policyEng,
		config.RescanConfig{Enabled: true, Interval: "24h", BatchSize: 10, MaxConcurrent: 1})

	before := time.Now().UTC()
	sched.runCycle(context.Background())

	for _, rid := range []string{id, "npm:gone:1.0"} {
		st := getArtifactStatus(t, db, rid)
		assert.Equal(t, model.StatusPendingScan, st.Status, rid)
		require.NotNil(t, st.RescanDueAt, rid)
		assert.True(t, st.RescanDueAt.After(before), rid)
		assert.True(t, st.RescanDueAt.Before(before.Add(maxRetryDelay+time.Minute)), "%s retried within %s, got %s", rid, maxRetryDelay, st.RescanDueAt)
	}
}

// licenseRecorder records the ExtraLicenses each scan received.
type licenseRecorder struct {
	mu   sync.Mutex
	seen [][]string
}

func (l *licenseRecorder) Name() string    { return "rec" }
func (l *licenseRecorder) Version() string { return "1" }
func (l *licenseRecorder) SupportedEcosystems() []scanner.Ecosystem {
	return []scanner.Ecosystem{scanner.EcosystemMaven}
}
func (l *licenseRecorder) HealthCheck(context.Context) error { return nil }
func (l *licenseRecorder) Scan(_ context.Context, a scanner.Artifact) (scanner.ScanResult, error) {
	l.mu.Lock()
	l.seen = append(l.seen, append([]string(nil), a.ExtraLicenses...))
	l.mu.Unlock()
	return scanner.ScanResult{Verdict: scanner.VerdictClean, Confidence: 1, ScannerID: "rec", ScannedAt: time.Now()}, nil
}

// A Maven (or Go) artifact's licenses come from the adapter (effective POM,
// module zip), not from a scanner, and are stored as licenses-only
// sbom_metadata. The rescan rebuilds ExtraLicenses from that row, so the
// license policy sees the same licenses as on a fresh fetch and the stored
// license data is kept.
func TestRescanScheduler_MavenPOMLicenses_UsedAndKept(t *testing.T) {
	db := setupTestDB(t)
	db.SetMaxOpenConns(1)
	tmpPath := createTempFile(t)
	const id = "maven__private:com.example:lib:1.0:lib-1.0.jar"
	insertTestArtifact(t, db, id, "maven__private", "com.example:lib", "1.0", model.StatusPendingScan, nil)

	blobs, err := local.NewLocalCacheStore(t.TempDir(), 1)
	require.NoError(t, err)
	store := sbom.NewStorage(db, blobs, "")
	require.NoError(t, store.WriteLicensesOnly(context.Background(), id, []string{"GPL-3.0-only"}, "effective-pom"))

	resolver := license.NewResolver(db, license.ResolverConfig{Global: license.Policy{Blocked: []string{"GPL-3.0-only"}, Source: "global"}})
	policyEng := policy.NewEngine(policy.EngineConfig{
		Mode:                policy.PolicyModeStrict,
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
	}, db, policy.WithLicenseEvaluator(license.NewEvaluator(), resolver, store, license.ActionAllow))
	rec := &licenseRecorder{}
	engine := scanner.NewEngine([]scanner.Scanner{rec}, 30*time.Second, 0)

	NewRescanScheduler(db, &stubCacheStore{paths: map[string]string{id: tmpPath}}, engine, policyEng, rescanCfg(10)).runCycle(context.Background())

	require.Len(t, rec.seen, 1)
	assert.Equal(t, []string{"GPL-3.0-only"}, rec.seen[0], "the rescan passes the stored POM licenses")
	st := getArtifactStatus(t, db, id)
	assert.Equal(t, model.StatusQuarantined, st.Status)
	assert.True(t, model.IsLicenseQuarantine(st.QuarantineReason), "license policy applied: %s", st.QuarantineReason)

	var licJSON, generator string
	require.NoError(t, db.QueryRow(`SELECT licenses_json, generator FROM sbom_metadata WHERE artifact_id = ?`, id).Scan(&licJSON, &generator))
	assert.JSONEq(t, `["GPL-3.0-only"]`, licJSON)
	assert.Equal(t, "effective-pom", generator)
}
