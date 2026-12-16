package api

import (
	"context"
	"errors"
	"strings"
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
)

// TestReEvaluateLicenses_StrictPolicyNoMetadata_QuarantinesAndReleases pins
// that license re-evaluation treats missing license data like the serve path
// (#396): a strict global policy soft-quarantines CLEAN artifacts without
// license metadata, and relaxing the policy releases them. Scanner
// quarantines and scan-pending rows without metadata are left alone.
// reEvalFixture is a server with a strict global license policy (allowlist
// MIT) and four artifacts: CLEAN without metadata, CLEAN with MIT, scan
// pending, scanner soft quarantine.
type reEvalFixture struct {
	s        *Server
	db       *config.GateDB
	resolver *license.Resolver
}

func setupReEval(t *testing.T, wrap func(sbom.Storage) sbom.Storage) *reEvalFixture {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	blobs, err := local.NewLocalCacheStore(t.TempDir(), 1)
	require.NoError(t, err)
	store := sbom.NewStorage(db, blobs, "")
	engStore := store
	if wrap != nil {
		engStore = wrap(store)
	}
	resolver := license.NewResolver(db, license.ResolverConfig{Global: license.Policy{Allowed: []string{"MIT"}, Source: "global"}})
	eng := policy.NewEngine(policy.EngineConfig{}, db,
		policy.WithLicenseEvaluator(license.NewEvaluator(), resolver, engStore, license.ActionAllow))
	s := NewServer(db, nil, nil, eng)
	s.SetSBOMStorage(store)

	now := time.Now().UTC()
	seed := func(id, status, reason string) {
		_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			VALUES (?, 'npm', ?, '1.0.0', '', 'abc', 1, ?, ?, '')`, id, id, now, now)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason) VALUES (?, ?, ?)`, id, status, reason)
		require.NoError(t, err)
	}
	seed("npm:nometa:1.0.0", string(model.StatusClean), "")
	seed("npm:mit:1.0.0", string(model.StatusClean), "")
	seed("npm:pending:1.0.0", string(model.StatusPendingScan), model.ScanUnavailableReason)
	seed("npm:flagged:1.0.0", string(model.StatusQuarantined), model.SoftReason("verdict MALICIOUS meets block threshold"))
	require.NoError(t, store.WriteLicensesOnly(context.Background(), "npm:mit:1.0.0", []string{"MIT"}, "test"))
	return &reEvalFixture{s: s, db: db, resolver: resolver}
}

func (f *reEvalFixture) status(t *testing.T, id string) (string, string) {
	t.Helper()
	var st, r string
	require.NoError(t, f.db.QueryRow(`SELECT status, COALESCE(quarantine_reason, '') FROM artifact_status WHERE artifact_id = ?`, id).Scan(&st, &r))
	return st, r
}

func TestReEvaluateLicenses_StrictPolicyNoMetadata_QuarantinesAndReleases(t *testing.T) {
	f := setupReEval(t, nil)
	status := func(id string) (string, string) { return f.status(t, id) }

	st := f.s.reEvaluateLicenses(context.Background())
	assert.Equal(t, 1, st.Quarantined)
	assert.Zero(t, st.Released)
	assert.Zero(t, st.Errors)
	s1, reason := status("npm:nometa:1.0.0")
	assert.Equal(t, string(model.StatusQuarantined), s1)
	assert.True(t, model.IsLicenseQuarantine(reason), reason)
	assert.True(t, strings.Contains(reason, "no license metadata"), reason)
	s1, _ = status("npm:mit:1.0.0")
	assert.Equal(t, string(model.StatusClean), s1, "an allowed license stays clean")
	s1, _ = status("npm:pending:1.0.0")
	assert.Equal(t, string(model.StatusPendingScan), s1, "a scan-pending row is left to the rescan scheduler")
	s1, _ = status("npm:flagged:1.0.0")
	assert.Equal(t, string(model.StatusQuarantined), s1)

	f.resolver.SetGlobal(license.Policy{Blocked: []string{"GPL-3.0-only"}, Source: "global"})
	st = f.s.reEvaluateLicenses(context.Background())
	assert.Zero(t, st.Quarantined)
	assert.Equal(t, 1, st.Released)
	s1, _ = status("npm:nometa:1.0.0")
	assert.Equal(t, string(model.StatusClean), s1, "relaxing the policy releases the license quarantine")
	_, reason = status("npm:flagged:1.0.0")
	assert.False(t, model.IsLicenseQuarantine(reason), "a scanner quarantine is never released by a license change")
}

// hardQuarantineDuringReEval makes the seam write a hard quarantine to id
// between the batch read and the compare-and-set update.
func hardQuarantineDuringReEval(t *testing.T, db *config.GateDB, id string) {
	t.Helper()
	reEvalBeforeWrite = func(artifactID string) {
		if artifactID != id {
			return
		}
		_, err := db.Exec(`UPDATE artifact_status SET status = ?, quarantine_reason = ? WHERE artifact_id = ?`,
			string(model.StatusQuarantined), "manual quarantine via API", id)
		require.NoError(t, err)
	}
	t.Cleanup(func() { reEvalBeforeWrite = nil })
}

// A hard quarantine written while the row is evaluated must survive the
// quarantine branch (it must not become a releasable soft license reason).
func TestReEvaluateLicenses_HardQuarantineDuringQuarantine_NotOverwritten(t *testing.T) {
	f := setupReEval(t, nil)
	hardQuarantineDuringReEval(t, f.db, "npm:nometa:1.0.0")

	st := f.s.reEvaluateLicenses(context.Background())
	assert.Zero(t, st.Quarantined)
	assert.Equal(t, 1, st.Skipped)
	s1, reason := f.status(t, "npm:nometa:1.0.0")
	assert.Equal(t, string(model.StatusQuarantined), s1)
	assert.Equal(t, "manual quarantine via API", reason)
}

// ... and the release branch (it must not clear it to CLEAN).
func TestReEvaluateLicenses_HardQuarantineDuringRelease_NotCleared(t *testing.T) {
	f := setupReEval(t, nil)
	require.Equal(t, 1, f.s.reEvaluateLicenses(context.Background()).Quarantined)
	f.resolver.SetGlobal(license.Policy{Blocked: []string{"GPL-3.0-only"}, Source: "global"})
	hardQuarantineDuringReEval(t, f.db, "npm:nometa:1.0.0")

	st := f.s.reEvaluateLicenses(context.Background())
	assert.Zero(t, st.Released)
	assert.Equal(t, 1, st.Skipped)
	s1, reason := f.status(t, "npm:nometa:1.0.0")
	assert.Equal(t, string(model.StatusQuarantined), s1)
	assert.Equal(t, "manual quarantine via API", reason)
}

// failingMetadata makes the license metadata read fail for one artifact.
type failingMetadata struct {
	sbom.Storage
	id string
}

func (f failingMetadata) GetMetadata(ctx context.Context, artifactID string) (*sbom.Metadata, error) {
	if artifactID == f.id {
		return nil, errors.New("db hiccup")
	}
	return f.Storage.GetMetadata(ctx, artifactID)
}

// A transient metadata read error is a fail-closed block at serve time, but
// re-evaluation must not persist it as a license quarantine.
func TestReEvaluateLicenses_MetadataReadError_Skipped(t *testing.T) {
	f := setupReEval(t, func(st sbom.Storage) sbom.Storage { return failingMetadata{Storage: st, id: "npm:mit:1.0.0"} })

	st := f.s.reEvaluateLicenses(context.Background())
	assert.GreaterOrEqual(t, st.Skipped, 1)
	s1, _ := f.status(t, "npm:mit:1.0.0")
	assert.Equal(t, string(model.StatusClean), s1, "a lookup error is not a license verdict")
}

// A PENDING_SCAN row waits for a required scanner. Re-evaluation must never
// turn it into a license quarantine: a lax project's license check would then
// serve it without the scanner verdict, and the rescan scheduler (which picks
// PENDING_SCAN rows only) would never scan it.
func TestReEvaluateLicenses_PendingScanWithBlockedLicense_Untouched(t *testing.T) {
	f := setupReEval(t, nil)
	now := time.Now().UTC()
	soft := model.SoftReason("verdict SUSPICIOUS meets quarantine threshold")
	for id, reason := range map[string]string{
		"npm:pending-gpl:1.0.0": model.ScanUnavailableReason,
		"npm:rescan-gpl:1.0.0":  soft,
	} {
		_, err := f.db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			VALUES (?, 'npm', ?, '1.0.0', '', 'abc', 1, ?, ?, '')`, id, id, now, now)
		require.NoError(t, err)
		_, err = f.db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason) VALUES (?, ?, ?)`,
			id, string(model.StatusPendingScan), reason)
		require.NoError(t, err)
		require.NoError(t, f.s.sbomStore.WriteLicensesOnly(context.Background(), id, []string{"GPL-3.0-only"}, "test"))
	}

	f.s.reEvaluateLicenses(context.Background())

	s1, reason := f.status(t, "npm:pending-gpl:1.0.0")
	assert.Equal(t, string(model.StatusPendingScan), s1)
	assert.Equal(t, model.ScanUnavailableReason, reason)
	s1, reason = f.status(t, "npm:rescan-gpl:1.0.0")
	assert.Equal(t, string(model.StatusPendingScan), s1)
	assert.Equal(t, soft, reason)
}
