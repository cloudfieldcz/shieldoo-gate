package adapter_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

func setupTestDB(t *testing.T) *config.GateDB {
	t.Helper()
	db, err := config.InitDB(config.DatabaseConfig{
		Backend: "",
		SQLite:  config.SQLiteConfig{Path: ":memory:"},
	})
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}

func insertTestArtifact(t *testing.T, db *config.GateDB, id, sha string) {
	t.Helper()
	_, err := db.Exec(
		`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		 VALUES (?, 'npm', 'test', '1.0.0', 'http://example.com', ?, 100, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '/tmp/test')`,
		id, sha)
	require.NoError(t, err)
	_, err = db.Exec(
		`INSERT INTO artifact_status (artifact_id, status) VALUES (?, 'CLEAN')`, id)
	require.NoError(t, err)
}

func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "integrity-test-*")
	require.NoError(t, err)
	_, err = f.WriteString(content)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	return f.Name()
}

func sha256hex(content string) string {
	h := sha256.Sum256([]byte(content))
	return hex.EncodeToString(h[:])
}

// --- ComputeSHA256 ---

func TestComputeSHA256_ValidFile(t *testing.T) {
	content := "hello world"
	path := writeTempFile(t, content)
	got, err := adapter.ComputeSHA256(path)
	require.NoError(t, err)
	assert.Equal(t, sha256hex(content), got)
}

func TestComputeSHA256_NonexistentFile_ReturnsError(t *testing.T) {
	_, err := adapter.ComputeSHA256("/nonexistent/path/to/file")
	assert.Error(t, err)
}

// --- VerifyCacheIntegrity ---

func TestVerifyCacheIntegrity_MatchingSHA256_ReturnsNil(t *testing.T) {
	db := setupTestDB(t)
	content := "clean artifact content"
	path := writeTempFile(t, content)
	insertTestArtifact(t, db, "npm:test:1.0.0", sha256hex(content))

	err := adapter.VerifyCacheIntegrity(db, "npm:test:1.0.0", path)
	assert.NoError(t, err)
}

func TestVerifyCacheIntegrity_MismatchSHA256_QuarantinesAndReturnsError(t *testing.T) {
	db := setupTestDB(t)
	path := writeTempFile(t, "actual file content")
	insertTestArtifact(t, db, "npm:test:1.0.0", "0000000000000000000000000000000000000000000000000000000000000000")

	err := adapter.VerifyCacheIntegrity(db, "npm:test:1.0.0", path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "INTEGRITY VIOLATION")

	// Verify artifact was quarantined.
	var status string
	require.NoError(t, db.Get(&status, `SELECT status FROM artifact_status WHERE artifact_id = ?`, "npm:test:1.0.0"))
	assert.Equal(t, string(model.StatusQuarantined), status)

	// Verify audit log was written.
	var eventType string
	require.NoError(t, db.Get(&eventType, `SELECT event_type FROM audit_log ORDER BY id DESC LIMIT 1`))
	assert.Equal(t, string(model.EventIntegrityViolation), eventType)
}

func TestVerifyCacheIntegrity_UnknownArtifact_ReturnsError(t *testing.T) {
	db := setupTestDB(t)
	path := writeTempFile(t, "content")

	err := adapter.VerifyCacheIntegrity(db, "npm:unknown:1.0.0", path)
	assert.Error(t, err) // Fail-closed: no DB record = error
}

func TestVerifyCacheIntegrity_FileNotFound_ReturnsError(t *testing.T) {
	db := setupTestDB(t)
	insertTestArtifact(t, db, "npm:test:1.0.0", "abc123")

	err := adapter.VerifyCacheIntegrity(db, "npm:test:1.0.0", "/nonexistent/file")
	assert.Error(t, err)
}

// --- VerifyUpstreamIntegrity ---

func TestVerifyUpstreamIntegrity_MatchingSHA256_ReturnsNil(t *testing.T) {
	db := setupTestDB(t)
	sha := "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
	insertTestArtifact(t, db, "npm:test:1.0.0", sha)

	err := adapter.VerifyUpstreamIntegrity(db, "npm:test:1.0.0", sha)
	assert.NoError(t, err)
}

func TestVerifyUpstreamIntegrity_MismatchSHA256_QuarantinesAndReturnsError(t *testing.T) {
	db := setupTestDB(t)
	insertTestArtifact(t, db, "npm:test:1.0.0", "aaaa000000000000000000000000000000000000000000000000000000000000")

	err := adapter.VerifyUpstreamIntegrity(db, "npm:test:1.0.0", "bbbb000000000000000000000000000000000000000000000000000000000000")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "INTEGRITY VIOLATION")
	assert.Contains(t, err.Error(), "upstream content changed")

	// Verify artifact was quarantined.
	var status string
	require.NoError(t, db.Get(&status, `SELECT status FROM artifact_status WHERE artifact_id = ?`, "npm:test:1.0.0"))
	assert.Equal(t, string(model.StatusQuarantined), status)
}

func TestVerifyUpstreamIntegrity_UnknownArtifact_ReturnsNil(t *testing.T) {
	db := setupTestDB(t)

	// No prior record — first download, should pass.
	err := adapter.VerifyUpstreamIntegrity(db, "npm:new:1.0.0", "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890")
	assert.NoError(t, err)
}

// Regression: synthetic typosquat-block rows persist with sha256="" because the
// proxy never downloaded the artifact. When an admin Releases the block and a
// real fetch happens, VerifyUpstreamIntegrity must treat the empty stored SHA
// as "no prior content to compare against" — otherwise the legitimate fetch
// trips a false integrity violation and the artifact gets re-quarantined.
func TestVerifyUpstreamIntegrity_EmptyExistingSHA_ReturnsNil(t *testing.T) {
	db := setupTestDB(t)
	// Synthetic typosquat row: known artifact ID but no recorded SHA.
	insertTestArtifact(t, db, "pypi:reqeusts:*", "")

	err := adapter.VerifyUpstreamIntegrity(db, "pypi:reqeusts:*",
		"abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890")
	require.NoError(t, err)

	// Status must remain CLEAN (no false-positive quarantine).
	var status string
	require.NoError(t, db.Get(&status,
		`SELECT status FROM artifact_status WHERE artifact_id = ?`, "pypi:reqeusts:*"))
	assert.Equal(t, "CLEAN", status)

	// And no INTEGRITY_VIOLATION audit entry written.
	var count int
	require.NoError(t, db.Get(&count,
		`SELECT COUNT(*) FROM audit_log WHERE event_type = ?`,
		string(model.EventIntegrityViolation)))
	assert.Equal(t, 0, count)
}

// --- VerifyCacheHitIntegrity (#416) ---

type fakeCacheReader struct {
	path string
	err  error
}

func (f fakeCacheReader) Get(context.Context, string) (string, error) { return f.path, f.err }

func TestVerifyCacheHitIntegrity_Match_ReturnsSamePath(t *testing.T) {
	db := setupTestDB(t)
	path := writeTempFile(t, "content")
	insertTestArtifact(t, db, "npm:test:1.0.0", sha256hex("content"))

	got, err := adapter.VerifyCacheHitIntegrity(context.Background(), db, fakeCacheReader{err: errors.New("must not re-read")}, "npm:test:1.0.0", path)
	require.NoError(t, err)
	assert.Equal(t, path, got)
}

func TestVerifyCacheHitIntegrity_StaleReadReplacedByWriter_ServesFreshNoQuarantine(t *testing.T) {
	db := setupTestDB(t)
	stale := writeTempFile(t, "old manifest")
	fresh := writeTempFile(t, "new manifest")
	insertTestArtifact(t, db, "docker:x:latest", sha256hex("new manifest"))

	got, err := adapter.VerifyCacheHitIntegrity(context.Background(), db, fakeCacheReader{path: fresh}, "docker:x:latest", stale)
	require.NoError(t, err)
	assert.Equal(t, fresh, got)
	var status string
	require.NoError(t, db.Get(&status, `SELECT status FROM artifact_status WHERE artifact_id = ?`, "docker:x:latest"))
	assert.Equal(t, string(model.StatusClean), status)
}

func TestVerifyCacheHitIntegrity_MismatchPersists_Quarantines(t *testing.T) {
	db := setupTestDB(t)
	tampered := writeTempFile(t, "tampered")
	insertTestArtifact(t, db, "npm:test:1.0.0", sha256hex("original"))

	_, err := adapter.VerifyCacheHitIntegrity(context.Background(), db, fakeCacheReader{path: tampered}, "npm:test:1.0.0", tampered)
	require.Error(t, err)
	var status string
	require.NoError(t, db.Get(&status, `SELECT status FROM artifact_status WHERE artifact_id = ?`, "npm:test:1.0.0"))
	assert.Equal(t, string(model.StatusQuarantined), status)
}

func TestVerifyCacheHitIntegrity_EntryGoneOnReread_ErrorNoQuarantine(t *testing.T) {
	db := setupTestDB(t)
	stale := writeTempFile(t, "old manifest")
	insertTestArtifact(t, db, "docker:x:latest", sha256hex("new manifest"))

	_, err := adapter.VerifyCacheHitIntegrity(context.Background(), db, fakeCacheReader{err: errors.New("not found")}, "docker:x:latest", stale)
	require.Error(t, err)
	var status string
	require.NoError(t, db.Get(&status, `SELECT status FROM artifact_status WHERE artifact_id = ?`, "docker:x:latest"))
	assert.Equal(t, string(model.StatusClean), status)
}
