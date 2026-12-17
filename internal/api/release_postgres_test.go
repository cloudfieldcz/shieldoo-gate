package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/api"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newPostgresTestServer returns a server on the scratch PostgreSQL named by
// SGW_TEST_POSTGRES_DSN, or skips. Rows are not cleaned up: callers use
// unique names so reruns against the same database do not collide.
func newPostgresTestServer(t *testing.T) (*api.Server, *config.GateDB) {
	t.Helper()
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := config.InitDB(config.DatabaseConfig{Backend: "postgres", Postgres: config.PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return api.NewServer(db, nil, nil, nil), db
}

// insertProjectRowPG inserts a project on PostgreSQL (lib/pq has no
// LastInsertId, so insertProjectRow cannot be reused).
func insertProjectRowPG(t *testing.T, db *config.GateDB, label string) int64 {
	t.Helper()
	var id int64
	require.NoError(t, db.QueryRowxContext(context.Background(), `INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
		VALUES (?, '', '', ?, 'test', TRUE) RETURNING id`, label, time.Now().UTC()).Scan(&id))
	return id
}

// The DENY check in the release handler runs inside a transaction; on
// PostgreSQL it used to send a literal `?` and every release returned 503.
func TestHandleReleaseArtifact_Postgres_SoftQuarantine_Returns200(t *testing.T) {
	srv, db := newPostgresTestServer(t)
	sfx := time.Now().UnixNano()
	pid := insertProjectRowPG(t, db, fmt.Sprintf("rel-pg-%d", sfx))
	name := fmt.Sprintf("evil%d", sfx)
	id := "pypi:" + name + ":0.1.0"
	insertTestArtifact(t, db, id, "pypi", name, "0.1.0")
	insertQuarantinedStatus(t, db, id, "soft quarantine: verdict MALICIOUS meets block threshold")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/"+id+"/release", map[string]any{"project_id": pid})
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	assert.EqualValues(t, pid, body["project_id"])
	assert.NotZero(t, body["override_id"])
	assert.Equal(t, "QUARANTINED", artifactStatus(t, db, id), "status is shared and stays unchanged")
}

func TestHandleReleaseArtifact_Postgres_ProjectDenyOverride_Returns409(t *testing.T) {
	srv, db := newPostgresTestServer(t)
	sfx := time.Now().UnixNano()
	pid := insertProjectRowPG(t, db, fmt.Sprintf("rel-pg-deny-%d", sfx))
	name := fmt.Sprintf("evil%d", sfx)
	id := "pypi:" + name + ":0.1.0"
	insertTestArtifact(t, db, id, "pypi", name, "0.1.0")
	insertQuarantinedStatus(t, db, id, "soft quarantine: verdict MALICIOUS meets block threshold")
	_, err := db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('pypi', ?, '', 'package', 'deny', ?, 'banned', 'test', ?, FALSE)`, name, pid, time.Now().UTC())
	require.NoError(t, err)

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/"+id+"/release", map[string]any{"project_id": pid})
	require.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	assert.Equal(t, "project_deny_override", body["error"])
}
