package component_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

type expiryAudit struct {
	mu      sync.Mutex
	entries []model.AuditEntry
}

func (a *expiryAudit) WriteVulnEvent(_ context.Context, e model.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, e)
	return nil
}

func (a *expiryAudit) countOf(ev model.EventType) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, e := range a.entries {
		if e.EventType == ev {
			n++
		}
	}
	return n
}

func createIgnoreExpiring(t *testing.T, store *component.Store, componentID int64, cve, pkg string, expiresAt *time.Time) *component.Ignore {
	t.Helper()
	ig, err := store.CreateIgnore(context.Background(), &component.Ignore{
		ComponentID: componentID, CVEID: cve, PackageName: pkg,
		Reason: "not reachable", CreatedByEmail: "ops@example.com", ExpiresAt: expiresAt,
	})
	require.NoError(t, err)
	return ig
}

func setIgnoreExpiry(t *testing.T, db *config.GateDB, id int64, at time.Time) {
	t.Helper()
	_, err := db.Exec(`UPDATE cve_ignores SET expires_at = ? WHERE id = ?`, at, id)
	require.NoError(t, err)
}

func TestFindActiveIgnoresForRun_ExpiredIgnore_Excluded(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)
	ctx := context.Background()

	componentID, runID, _ := seedRunWithFindings(t, db, "api", "CVE-2026-1111", "urllib3", "1.26.0")
	past := time.Now().UTC().Add(-time.Minute)
	future := time.Now().UTC().Add(time.Hour)
	createIgnoreExpiring(t, store, componentID, "CVE-2026-1111", "urllib3", &past)
	live := createIgnoreExpiring(t, store, componentID, "CVE-2026-2222", "urllib3", &future)
	forever := createIgnoreExpiring(t, store, componentID, "CVE-2026-3333", "urllib3", nil)

	mapping, err := store.FindActiveIgnoresForRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, map[component.IgnoreKey]int64{
		{CVEID: "CVE-2026-2222", PackageName: "urllib3"}: live.ID,
		{CVEID: "CVE-2026-3333", PackageName: "urllib3"}: forever.ID,
	}, mapping)
}

// An ignore that is live for the first run and expires before the next one must stop
// suppressing on the next run, even before the hourly expiry sweep has revoked it.
func TestFindActiveIgnoresForRun_IgnoreExpiresBetweenRuns_NotAppliedToSecondRun(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)
	ctx := context.Background()

	componentID, runID, _ := seedRunWithFindings(t, db, "api", "CVE-2026-1111", "urllib3", "1.26.0")
	future := time.Now().UTC().Add(time.Hour)
	ig := createIgnoreExpiring(t, store, componentID, "CVE-2026-1111", "urllib3", &future)

	first, err := store.FindActiveIgnoresForRun(ctx, runID)
	require.NoError(t, err)
	assert.Contains(t, first, component.IgnoreKey{CVEID: "CVE-2026-1111", PackageName: "urllib3"})

	setIgnoreExpiry(t, db, ig.ID, time.Now().UTC().Add(-time.Second))

	second, err := store.FindActiveIgnoresForRun(ctx, runID)
	require.NoError(t, err)
	assert.Empty(t, second)
}

func TestListActiveIgnores_ExpiredIgnore_Excluded(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)

	componentID, _, _ := seedRunWithFindings(t, db, "api", "CVE-2026-1111", "urllib3", "1.26.0")
	past := time.Now().UTC().Add(-time.Minute)
	createIgnoreExpiring(t, store, componentID, "CVE-2026-1111", "urllib3", &past)
	live := createIgnoreExpiring(t, store, componentID, "CVE-2026-2222", "urllib3", nil)

	active, err := store.ListActiveIgnores(context.Background(), componentID)
	require.NoError(t, err)
	require.Len(t, active, 1)
	assert.Equal(t, live.ID, active[0].ID)
}

func TestIgnoreService_ExpireDue_RevokesClearsSuppressionAuditsOnce(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)
	audit := &expiryAudit{}
	svc := component.NewIgnoreService(component.IgnoreServiceConfig{}, store, audit)
	ctx := context.Background()

	componentID, runID, findings := seedRunWithFindings(t, db, "api", "CVE-2026-1111", "urllib3", "1.26.0")
	future := time.Now().UTC().Add(time.Hour)
	ig := createIgnoreExpiring(t, store, componentID, "CVE-2026-1111", "urllib3", &future)
	require.NoError(t, store.ApplySuppression(ctx, ig.ID, runID))
	require.Equal(t, findings, suppressedFindingIDs(t, db, runID))

	// Not due yet: nothing happens.
	n, err := svc.ExpireDue(ctx, time.Now().UTC())
	require.NoError(t, err)
	assert.Equal(t, 0, n)

	setIgnoreExpiry(t, db, ig.ID, time.Now().UTC().Add(-time.Second))
	n, err = svc.ExpireDue(ctx, time.Now().UTC())
	require.NoError(t, err)
	assert.Equal(t, 1, n)

	got, err := store.GetIgnore(ctx, ig.ID)
	require.NoError(t, err)
	require.NotNil(t, got.RevokedAt, "an expired ignore is revoked by the sweep")
	assert.Equal(t, component.IgnoreExpirySystemActor, got.RevokedByEmail)
	assert.Empty(t, suppressedFindingIDs(t, db, runID), "suppression on the latest run is cleared")
	assert.Equal(t, 1, audit.countOf(model.EventIgnoreExpired))

	// A second sweep (or another replica) does not revoke or audit again.
	n, err = svc.ExpireDue(ctx, time.Now().UTC())
	require.NoError(t, err)
	assert.Equal(t, 0, n)
	assert.Equal(t, 1, audit.countOf(model.EventIgnoreExpired))
}

// An expired ignore the hourly sweep has not reached yet must not block re-creating
// the same ignore (unique active index on component, cve, package).
func TestIgnoreService_Create_ExpiredUnsweptIgnore_Succeeds(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)
	svc := component.NewIgnoreService(component.IgnoreServiceConfig{}, store, &expiryAudit{})
	ctx := context.Background()

	componentID, _, _ := seedRunWithFindings(t, db, "api", "CVE-2026-1111", "urllib3", "1.26.0")
	past := time.Now().UTC().Add(-time.Minute)
	old := createIgnoreExpiring(t, store, componentID, "CVE-2026-1111", "urllib3", &past)

	created, err := svc.Create(ctx, componentID, "CVE-2026-1111", "urllib3", "", "re-approved", nil, false, "ops@example.com", 0)
	require.NoError(t, err)
	assert.NotEqual(t, old.ID, created.ID)

	prev, err := store.GetIgnore(ctx, old.ID)
	require.NoError(t, err)
	assert.NotNil(t, prev.RevokedAt)
}

// On SQLite expires_at is TEXT and compared lexically with a UTC "now". An ignore
// submitted with a +14:00 offset must still stop suppressing at its real instant.
func TestFindActiveIgnoresForRun_NonUTCOffsetExpiredIgnore_Excluded(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)
	ctx := context.Background()

	componentID, runID, _ := seedRunWithFindings(t, db, "api", "CVE-2026-1111", "urllib3", "1.26.0")
	kiritimati := time.FixedZone("+14", 14*3600)
	past := time.Now().Add(-time.Hour).In(kiritimati)
	createIgnoreExpiring(t, store, componentID, "CVE-2026-1111", "urllib3", &past)

	mapping, err := store.FindActiveIgnoresForRun(ctx, runID)
	require.NoError(t, err)
	assert.Empty(t, mapping, "an ignore one hour past expiry must not suppress, whatever offset it was written with")
}

// A negative offset must not expire an ignore early either.
func TestFindActiveIgnoresForRun_NegativeOffsetLiveIgnore_Included(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)
	ctx := context.Background()

	componentID, runID, _ := seedRunWithFindings(t, db, "api", "CVE-2026-1111", "urllib3", "1.26.0")
	future := time.Now().Add(time.Hour).In(time.FixedZone("-12", -12*3600))
	createIgnoreExpiring(t, store, componentID, "CVE-2026-1111", "urllib3", &future)

	mapping, err := store.FindActiveIgnoresForRun(ctx, runID)
	require.NoError(t, err)
	assert.Len(t, mapping, 1)
}

func TestIgnoreService_Create_NonUTCExpiry_StoredAsUTC(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)
	svc := component.NewIgnoreService(component.IgnoreServiceConfig{}, store, nil)

	componentID, _, _ := seedRunWithFindings(t, db, "api", "CVE-2026-1111", "urllib3", "1.26.0")
	exp := time.Now().Add(48 * time.Hour).In(time.FixedZone("+14", 14*3600))
	ig, err := svc.Create(context.Background(), componentID, "CVE-2026-1111", "urllib3", "", "temporary", &exp, false, "ops@example.com", 0)
	require.NoError(t, err)

	var raw string
	require.NoError(t, db.Get(&raw, `SELECT CAST(expires_at AS TEXT) FROM cve_ignores WHERE id = ?`, ig.ID))
	assert.Contains(t, raw, "+00:00", "expires_at must be persisted in UTC")
}
