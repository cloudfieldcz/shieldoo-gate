package api

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// TestQueueManualRescan_HardQuarantineAfterCheck_NotOverwritten covers the
// race between the rescan handler's hard-quarantine check and its upsert: a
// hard quarantine written in between must survive the upsert.
func TestQueueManualRescan_HardQuarantineAfterCheck_NotOverwritten(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC()

	for _, id := range []string{"hard", "upper", "soft", "clean", "new"} {
		_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			VALUES (?, 'pypi', ?, '1.0', '', '', 0, ?, ?, '')`, id, id, now, now)
		require.NoError(t, err)
	}
	for id, st := range map[string][2]any{
		"hard":  {"QUARANTINED", "manual quarantine via API"},
		"upper": {"QUARANTINED", "SOFT QUARANTINE: not the exact marker"},
		"soft":  {"QUARANTINED", "soft quarantine: verdict MALICIOUS meets block threshold"},
		"clean": {"CLEAN", nil},
	} {
		_, err := db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason) VALUES (?, ?, ?)`, id, st[0], st[1])
		require.NoError(t, err)
	}

	want := map[string]struct {
		queued bool
		status string
	}{
		"hard":  {false, "QUARANTINED"},
		"upper": {false, "QUARANTINED"},
		"soft":  {true, "PENDING_SCAN"},
		"clean": {true, "PENDING_SCAN"},
		"new":   {true, "PENDING_SCAN"},
	}
	for id, w := range want {
		tx, err := db.BeginTxx(context.Background(), nil)
		require.NoError(t, err)
		queued, err := queueManualRescan(context.Background(), tx, id, now)
		require.NoError(t, err)
		require.NoError(t, tx.Commit())
		assert.Equal(t, w.queued, queued, id)
		var status string
		require.NoError(t, db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = ?`, id).Scan(&status))
		assert.Equal(t, w.status, status, id)
	}
}

// A manual rescan starts a fresh retry sequence: the failure count that
// drives the scheduler's backoff is reset.
func TestQueueManualRescan_ResetsRescanAttempts(t *testing.T) {
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	now := time.Now().UTC()
	_, err = db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES ('p', 'pypi', 'p', '1.0', '', '', 0, ?, ?, '')`, now, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, rescan_attempts) VALUES ('p', 'PENDING_SCAN', 6)`)
	require.NoError(t, err)

	tx, err := db.BeginTxx(context.Background(), nil)
	require.NoError(t, err)
	_, err = queueManualRescan(context.Background(), tx, "p", now)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())

	var attempts int
	require.NoError(t, db.Get(&attempts, `SELECT rescan_attempts FROM artifact_status WHERE artifact_id = 'p'`))
	assert.Equal(t, 0, attempts)
}
