package api

import (
	"context"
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
func TestReEvaluateLicenses_StrictPolicyNoMetadata_QuarantinesAndReleases(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	blobs, err := local.NewLocalCacheStore(t.TempDir(), 1)
	require.NoError(t, err)
	store := sbom.NewStorage(db, blobs, "")
	resolver := license.NewResolver(db, license.ResolverConfig{Global: license.Policy{Allowed: []string{"MIT"}, Source: "global"}})
	eng := policy.NewEngine(policy.EngineConfig{}, db,
		policy.WithLicenseEvaluator(license.NewEvaluator(), resolver, store, license.ActionAllow))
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

	status := func(id string) (string, string) {
		var st, r string
		require.NoError(t, db.QueryRow(`SELECT status, COALESCE(quarantine_reason, '') FROM artifact_status WHERE artifact_id = ?`, id).Scan(&st, &r))
		return st, r
	}

	q, rel, errs := s.reEvaluateLicenses(context.Background())
	assert.Equal(t, 1, q)
	assert.Zero(t, rel)
	assert.Zero(t, errs)
	st, reason := status("npm:nometa:1.0.0")
	assert.Equal(t, string(model.StatusQuarantined), st)
	assert.True(t, model.IsLicenseQuarantine(reason), reason)
	assert.True(t, strings.Contains(reason, "no license metadata"), reason)
	st, _ = status("npm:mit:1.0.0")
	assert.Equal(t, string(model.StatusClean), st, "an allowed license stays clean")
	st, _ = status("npm:pending:1.0.0")
	assert.Equal(t, string(model.StatusPendingScan), st, "a scan-pending row is left to the rescan scheduler")
	st, _ = status("npm:flagged:1.0.0")
	assert.Equal(t, string(model.StatusQuarantined), st)

	resolver.SetGlobal(license.Policy{Blocked: []string{"GPL-3.0-only"}, Source: "global"})
	q, rel, _ = s.reEvaluateLicenses(context.Background())
	assert.Zero(t, q)
	assert.Equal(t, 1, rel)
	st, _ = status("npm:nometa:1.0.0")
	assert.Equal(t, string(model.StatusClean), st, "relaxing the policy releases the license quarantine")
	_, reason = status("npm:flagged:1.0.0")
	assert.False(t, model.IsLicenseQuarantine(reason), "a scanner quarantine is never released by a license change")
}
