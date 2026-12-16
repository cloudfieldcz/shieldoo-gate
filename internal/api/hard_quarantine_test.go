package api_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ADR-023: a hard quarantine cannot be released and a later scan must not
// overwrite it.

func TestHandleReleaseArtifact_UnmarkedReason_Returns409(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
	insertQuarantinedStatus(t, db, "pypi:evil:0.1.0", "verdict MALICIOUS meets block threshold")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/release", map[string]any{"project_id": pid})
	assert.Equal(t, http.StatusConflict, resp.Code, "an unknown reason is a hard quarantine: %s", resp.Body.String())
}

func TestHandleReleaseArtifact_StatusReadError_Returns503(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
	_, err := db.Exec(`DROP TABLE artifact_status`)
	require.NoError(t, err)

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/release", map[string]any{"project_id": pid})
	assert.Equal(t, http.StatusServiceUnavailable, resp.Code, resp.Body.String())
	var n int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM policy_overrides`).Scan(&n))
	assert.Equal(t, 0, n, "fail closed: no override on a status read error")
}

func TestHandleRescanArtifact_HardQuarantine_Returns409(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
	insertQuarantinedStatus(t, db, "pypi:evil:0.1.0", "manual quarantine via API")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/rescan", nil)
	assert.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
	assert.Equal(t, "QUARANTINED", artifactStatus(t, db, "pypi:evil:0.1.0"))
}

func TestHandleRescanQuarantined_HardQuarantine_IsSkipped(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:hard:1.0", "pypi", "hard", "1.0")
	insertTestArtifact(t, db, "pypi:soft:1.0", "pypi", "soft", "1.0")
	insertQuarantinedStatus(t, db, "pypi:hard:1.0", "INTEGRITY VIOLATION: x")
	insertQuarantinedStatus(t, db, "pypi:soft:1.0", "soft quarantine: verdict MALICIOUS meets block threshold")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/admin/rescan-quarantined", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, "QUARANTINED", artifactStatus(t, db, "pypi:hard:1.0"))
	assert.Equal(t, "PENDING_SCAN", artifactStatus(t, db, "pypi:soft:1.0"))
}
