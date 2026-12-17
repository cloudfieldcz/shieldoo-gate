package adapter

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

type countingAlerter struct {
	mu      sync.Mutex
	entries []model.AuditEntry
}

func (c *countingAlerter) Dispatch(_ context.Context, e model.AuditEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = append(c.entries, e)
}
func (c *countingAlerter) Close() error { return nil }

func TestWriteAuditLog_RepeatedBlocked_DebouncesAlertKeepsRows(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	prev := globalAlerter.Load()
	al := &countingAlerter{}
	SetAlerter(al)
	ResetBlockedAlertDebounce()
	t.Cleanup(func() {
		globalAlerter.Store(prev)
		ResetBlockedAlertDebounce()
	})

	p1, p2 := int64(1), int64(2)
	blocked := func(id, reason string, project *int64) {
		require.NoError(t, WriteAuditLog(db, model.AuditEntry{EventType: model.EventBlocked, ArtifactID: id, Reason: reason, ProjectID: project}))
	}
	for i := 0; i < 3; i++ {
		blocked("npm:evil:1.0.0", CachedRefusalQuarantined, &p1)
	}
	blocked("npm:evil:1.0.0", UncachedRefusalHardQuarantine, &p1) // other reason
	blocked("npm:evil:1.0.0", CachedRefusalQuarantined, &p2)      // other project
	blocked("npm:evil:1.0.0", CachedRefusalQuarantined, nil)      // no project
	blocked("npm:other:1.0.0", CachedRefusalQuarantined, &p1)     // other artifact
	for i := 0; i < 2; i++ {                                      // other events are not debounced
		require.NoError(t, WriteAuditLog(db, model.AuditEntry{EventType: model.EventQuarantined, ArtifactID: "npm:evil:1.0.0", Reason: "x"}))
	}

	var rows int
	require.NoError(t, db.Get(&rows, `SELECT COUNT(*) FROM audit_log`))
	assert.Equal(t, 9, rows, "every audit row is kept")
	al.mu.Lock()
	defer al.mu.Unlock()
	assert.Len(t, al.entries, 7, "3 identical BLOCKED rows alert once")
}

func TestWriteAuditLog_BlockedAfterInterval_AlertsAgain(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	prev := globalAlerter.Load()
	al := &countingAlerter{}
	SetAlerter(al)
	ResetBlockedAlertDebounce()
	now := blockedAlertDebounce.now()
	blockedAlertDebounce.now = func() time.Time { return now }
	t.Cleanup(func() {
		globalAlerter.Store(prev)
		blockedAlertDebounce.now = time.Now
		ResetBlockedAlertDebounce()
	})
	e := model.AuditEntry{EventType: model.EventBlocked, ArtifactID: "npm:evil:1.0.0", Reason: CachedRefusalQuarantined}
	require.NoError(t, WriteAuditLog(db, e))
	require.NoError(t, WriteAuditLog(db, e))
	now = now.Add(BlockedAlertInterval)
	require.NoError(t, WriteAuditLog(db, e))
	al.mu.Lock()
	defer al.mu.Unlock()
	assert.Len(t, al.entries, 2)
}
