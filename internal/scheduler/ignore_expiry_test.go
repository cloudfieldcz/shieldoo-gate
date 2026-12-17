package scheduler_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scheduler"
)

func TestIgnoreExpiryWatcher_RunOnce_ExpiredIgnore_Revoked(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	store := component.NewStore(db)

	res, err := db.Exec(`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (1, 'api', 'pypi', 1)`)
	require.NoError(t, err)
	componentID, err := res.LastInsertId()
	require.NoError(t, err)

	past := time.Now().UTC().Add(-time.Minute)
	ig, err := store.CreateIgnore(ctx, &component.Ignore{
		ComponentID: componentID, CVEID: "CVE-2026-1111", PackageName: "urllib3",
		Reason: "temporary", CreatedByEmail: "ops@example.com", ExpiresAt: &past,
	})
	require.NoError(t, err)
	kept, err := store.CreateIgnore(ctx, &component.Ignore{
		ComponentID: componentID, CVEID: "CVE-2026-2222", PackageName: "urllib3",
		Reason: "permanent", CreatedByEmail: "ops@example.com",
	})
	require.NoError(t, err)

	w := scheduler.NewIgnoreExpiryWatcher(scheduler.IgnoreExpiryConfig{},
		component.NewIgnoreService(component.IgnoreServiceConfig{}, store, nil))
	w.RunOnce(ctx)

	got, err := store.GetIgnore(ctx, ig.ID)
	require.NoError(t, err)
	assert.NotNil(t, got.RevokedAt)
	assert.Equal(t, component.IgnoreExpirySystemActor, got.RevokedByEmail)
	got, err = store.GetIgnore(ctx, kept.ID)
	require.NoError(t, err)
	assert.Nil(t, got.RevokedAt)
}
