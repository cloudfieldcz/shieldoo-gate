package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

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

// A reason is soft only with the exact lower-case prefix (model.IsHardQuarantine);
// SQLite LIKE ignores ASCII case, so the bulk rescan must not use it.
func TestHandleRescanQuarantined_UpperCaseSoftPrefix_IsHardAndSkipped(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:hard:1.0", "pypi", "hard", "1.0")
	insertQuarantinedStatus(t, db, "pypi:hard:1.0", "SOFT QUARANTINE: verdict MALICIOUS meets block threshold")

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/admin/rescan-quarantined", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, "QUARANTINED", artifactStatus(t, db, "pypi:hard:1.0"))
}

// A release cannot help a project with an active DENY override for the
// artifact: DENY wins over ALLOW, so the handler refuses with 409 instead of
// reporting a release that does not take effect.
func TestHandleReleaseArtifact_ProjectDenyOverride_Returns409(t *testing.T) {
	for _, tc := range []struct{ name, scope, version string }{
		{"version", "version", "0.1.0"},
		{"package", "package", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, db := newTestServer(t)
			pid := insertProjectRow(t, db, "team-a")
			other := insertProjectRow(t, db, "team-b")
			insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
			insertQuarantinedStatus(t, db, "pypi:evil:0.1.0", "soft quarantine: verdict MALICIOUS meets block threshold")
			_, err := db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
				VALUES ('pypi', 'evil', ?, ?, 'deny', ?, 'banned', 'test', ?, FALSE)`, tc.version, tc.scope, pid, time.Now().UTC())
			require.NoError(t, err)

			resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/release", map[string]any{"project_id": pid})
			require.Equal(t, http.StatusConflict, resp.Code, resp.Body.String())
			var body map[string]any
			require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
			assert.Equal(t, "project_deny_override", body["error"])
			assert.NotEmpty(t, body["message"])
			var n int
			require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM policy_overrides WHERE kind = 'allow'`).Scan(&n))
			assert.Equal(t, 0, n, "no ALLOW override behind a DENY")

			// The DENY belongs to team-a only; team-b can still release.
			resp = doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/release", map[string]any{"project_id": other})
			assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		})
	}
}

// A revoked or expired DENY does not block the release.
func TestHandleReleaseArtifact_InactiveDenyOverride_Returns200(t *testing.T) {
	srv, db := newTestServer(t)
	pid := insertProjectRow(t, db, "team-a")
	insertTestArtifact(t, db, "pypi:evil:0.1.0", "pypi", "evil", "0.1.0")
	insertQuarantinedStatus(t, db, "pypi:evil:0.1.0", "soft quarantine: verdict MALICIOUS meets block threshold")
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, revoked)
		VALUES ('pypi', 'evil', '0.1.0', 'version', 'deny', ?, 'old', 'test', ?, TRUE)`, pid, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO policy_overrides (ecosystem, name, version, scope, kind, project_id, reason, created_by, created_at, expires_at, revoked)
		VALUES ('pypi', 'evil', '', 'package', 'deny', ?, 'expired', 'test', ?, ?, FALSE)`, pid, now, now.Add(-time.Hour))
	require.NoError(t, err)

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/artifacts/pypi:evil:0.1.0/release", map[string]any{"project_id": pid})
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
}

func TestHandleRescanQuarantined_ResetsRescanAttempts(t *testing.T) {
	srv, db := newTestServer(t)
	insertTestArtifact(t, db, "pypi:soft:1.0", "pypi", "soft", "1.0")
	insertQuarantinedStatus(t, db, "pypi:soft:1.0", "soft quarantine: verdict MALICIOUS meets block threshold")
	_, err := db.Exec(`UPDATE artifact_status SET rescan_attempts = 5 WHERE artifact_id = 'pypi:soft:1.0'`)
	require.NoError(t, err)

	resp := doJSON(t, srv, http.MethodPost, "/api/v1/admin/rescan-quarantined", nil)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var attempts int
	require.NoError(t, db.Get(&attempts, `SELECT rescan_attempts FROM artifact_status WHERE artifact_id = 'pypi:soft:1.0'`))
	assert.Equal(t, 0, attempts)
}
