package notification

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

func newTestDB(t *testing.T) *config.GateDB {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestNormalizeRecipients_ValidMixedCase_LowercasedSortedDeduped(t *testing.T) {
	got, err := NormalizeRecipients([]string{" Ops@Example.com ", "dev@example.com", "ops@example.com", ""})
	require.NoError(t, err)
	assert.Equal(t, []string{"dev@example.com", "ops@example.com"}, got)
}

func TestNormalizeRecipients_Empty_ReturnsEmpty(t *testing.T) {
	got, err := NormalizeRecipients(nil)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestNormalizeRecipients_InvalidAddress_ReturnsError(t *testing.T) {
	cases := []string{
		"not-an-address",
		"Ops <ops@example.com>",            // display names are not accepted
		"ops@example.com\r\nBcc: x@y.z",    // header injection
		"ops@example.com, dev@example.com", // two addresses in one entry
		"@example.com",
		"ops@",
		strings.Repeat("a", 250) + "@example.com",
	}
	for _, c := range cases {
		_, err := NormalizeRecipients([]string{c})
		assert.ErrorIs(t, err, ErrInvalidRecipient, "input %q", c)
	}
}

func TestNormalizeRecipients_TooMany_ReturnsError(t *testing.T) {
	var in []string
	for i := 0; i <= MaxRecipientsPerProject; i++ {
		in = append(in, "u"+strings.Repeat("x", i)+"@example.com")
	}
	_, err := NormalizeRecipients(in)
	assert.ErrorIs(t, err, ErrTooManyRecipients)
}

func TestRecipientStore_Replace_AddsAndRemoves(t *testing.T) {
	db := newTestDB(t)
	s := NewRecipientStore(db)
	ctx := context.Background()

	added, removed, err := s.Replace(ctx, 1, []string{"a@example.com", "b@example.com"}, "admin@example.com")
	require.NoError(t, err)
	assert.Equal(t, 2, added)
	assert.Equal(t, 0, removed)

	added, removed, err = s.Replace(ctx, 1, []string{"b@example.com", "c@example.com"}, "admin@example.com")
	require.NoError(t, err)
	assert.Equal(t, 1, added)
	assert.Equal(t, 1, removed)

	got, err := s.List(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, []string{"b@example.com", "c@example.com"}, got)
}

func TestRecipientStore_Replace_EmptyList_ClearsProject(t *testing.T) {
	db := newTestDB(t)
	s := NewRecipientStore(db)
	ctx := context.Background()

	_, _, err := s.Replace(ctx, 1, []string{"a@example.com"}, "")
	require.NoError(t, err)
	_, removed, err := s.Replace(ctx, 1, nil, "")
	require.NoError(t, err)
	assert.Equal(t, 1, removed)

	got, err := s.List(ctx, 1)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestRecipientStore_List_UnknownProject_ReturnsEmpty(t *testing.T) {
	db := newTestDB(t)
	got, err := NewRecipientStore(db).List(context.Background(), 999)
	require.NoError(t, err)
	assert.Empty(t, got)
}

// Concurrent replaces (read the list, then write it) must all succeed on a
// WAL SQLite file: a deferred transaction that reads first fails with
// SQLITE_BUSY_SNAPSHOT when another writer commits in between.
func TestRecipientStoreReplace_ConcurrentSQLiteWAL_AllSucceed(t *testing.T) {
	db, err := config.InitDB(config.DatabaseConfig{Backend: "sqlite", SQLite: config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "gate.db")}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	store := NewRecipientStore(db)

	const n = 16
	pids := make([]int64, n)
	for i := range pids {
		pids[i] = seedProject(t, db, fmt.Sprintf("p%d", i))
	}
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, errs[i] = store.Replace(context.Background(), pids[i], []string{fmt.Sprintf("ops%d@example.com", i)}, "admin")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		assert.NoError(t, err, "replace %d", i)
	}
}
