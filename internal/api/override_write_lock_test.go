package api_test

import (
	"fmt"
	"net/http"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/api"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
)

// Concurrent override creates on different keys must all succeed on a WAL
// SQLite file: a deferred transaction that reads before it writes would fail
// with SQLITE_BUSY_SNAPSHOT (a 500) when another writer commits in between.
func TestOverrideCreate_ConcurrentSQLiteWAL_AllSucceed(t *testing.T) {
	db, err := config.InitDB(config.DatabaseConfig{Backend: "sqlite", SQLite: config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "gate.db")}})
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	srv := api.NewServer(db, nil, nil, nil)
	svc, err := project.NewService(project.Config{Mode: project.ModeStrict}, db)
	require.NoError(t, err)
	t.Cleanup(svc.Stop)
	srv.SetProjectService(svc)
	pid := seedProject(t, svc, "wal")

	const n = 24
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("pkg-%d", i)
			if i%2 == 0 {
				codes[i] = doJSON(t, srv, http.MethodPost, fmt.Sprintf("/api/v1/projects/%d/overrides", pid), map[string]string{
					"ecosystem": "npm", "name": name, "scope": "package", "kind": "allow", "reason": "c",
				}).Code
			} else {
				codes[i] = doJSON(t, srv, http.MethodPost, "/api/v1/overrides", map[string]any{
					"project_id": pid, "ecosystem": "npm", "name": name, "scope": "package", "kind": "allow", "reason": "c",
				}).Code
			}
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		assert.Equal(t, http.StatusCreated, c, "request %d", i)
	}
}

// Concurrent revokes (read the row, then update it) must all succeed on a
// WAL SQLite file, like creates.
func TestOverrideRevoke_ConcurrentSQLiteWAL_AllSucceed(t *testing.T) {
	db, err := config.InitDB(config.DatabaseConfig{Backend: "sqlite", SQLite: config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "gate.db")}})
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	srv := api.NewServer(db, nil, nil, nil)
	svc, err := project.NewService(project.Config{Mode: project.ModeStrict}, db)
	require.NoError(t, err)
	t.Cleanup(svc.Stop)
	srv.SetProjectService(svc)
	pid := seedProject(t, svc, "wal")

	const n = 24
	ids := make([]int64, n)
	for i := 0; i < n; i++ {
		require.NoError(t, db.QueryRow(`INSERT INTO policy_overrides (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, revoked)
			VALUES ('npm', ?, '', 'package', ?, 'allow', 'r', 't', CURRENT_TIMESTAMP, FALSE) RETURNING id`, fmt.Sprintf("pkg-%d", i), pid).Scan(&ids[i]))
	}
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = doJSON(t, srv, http.MethodDelete, fmt.Sprintf("/api/v1/overrides/%d", ids[i]), nil).Code
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		assert.Equal(t, http.StatusOK, c, "request %d", i)
	}
}
