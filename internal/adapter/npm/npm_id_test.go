package npm_test

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/npm"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// twinUpstream serves a different tarball body for the scoped @foo/bar and the
// unscoped foo_bar, which pre-#412 shared the artifact ID npm:foo_bar:1.0.0.
func setupNPMTwin(t *testing.T) (*npm.NPMAdapter, *config.GateDB, *local.LocalCacheStore, *int) {
	t.Helper()
	hits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		switch r.URL.Path {
		case "/@foo/bar/-/bar-1.0.0.tgz":
			_, _ = w.Write([]byte("scoped-foo-bar-tarball"))
		case "/foo_bar/-/foo_bar-1.0.0.tgz":
			_, _ = w.Write([]byte("unscoped-foo_bar-tarball"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(upstream.Close)

	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
		MinimumConfidence:   0.7,
	}, db)
	a := npm.NewNPMAdapter(db, cacheStore, scanner.NewEngine(nil, 30*time.Second, 0), policyEngine,
		config.UpstreamSet{Default: upstream.URL}, config.TagMutabilityConfig{})
	return a, db, cacheStore, &hits
}

func getTarball(t *testing.T, a *npm.NPMAdapter, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func TestNPMAdapter_ScopedAndUnscopedTwin_DistinctIDsAndCacheEntries(t *testing.T) {
	a, db, cacheStore, hits := setupNPMTwin(t)

	scoped := getTarball(t, a, "/@foo/bar/-/bar-1.0.0.tgz")
	require.Equal(t, http.StatusOK, scoped.Code)
	assert.Equal(t, "scoped-foo-bar-tarball", scoped.Body.String())
	unscoped := getTarball(t, a, "/foo_bar/-/foo_bar-1.0.0.tgz")
	require.Equal(t, http.StatusOK, unscoped.Code, unscoped.Body.String())
	assert.Equal(t, "unscoped-foo_bar-tarball", unscoped.Body.String())

	var scopedName, unscopedName string
	require.NoError(t, db.QueryRow(`SELECT name FROM artifacts WHERE id = ?`, "npm:_3_foo_bar:1.0.0").Scan(&scopedName))
	require.NoError(t, db.QueryRow(`SELECT name FROM artifacts WHERE id = ?`, "npm:foo_bar:1.0.0").Scan(&unscopedName))
	assert.Equal(t, "@foo/bar", scopedName)
	assert.Equal(t, "foo_bar", unscopedName)

	scopedPath, err := cacheStore.Get(t.Context(), "npm:_3_foo_bar:1.0.0")
	require.NoError(t, err)
	unscopedPath, err := cacheStore.Get(t.Context(), "npm:foo_bar:1.0.0")
	require.NoError(t, err)
	assert.NotEqual(t, scopedPath, unscopedPath)

	// Cache hits serve each package its own bytes.
	before := *hits
	assert.Equal(t, "scoped-foo-bar-tarball", getTarball(t, a, "/@foo/bar/-/bar-1.0.0.tgz").Body.String())
	assert.Equal(t, "unscoped-foo_bar-tarball", getTarball(t, a, "/foo_bar/-/foo_bar-1.0.0.tgz").Body.String())
	assert.Equal(t, before, *hits, "second requests must be cache hits")
}

func TestNPMAdapter_UnscopedTwinQuarantined_ScopedStillServed(t *testing.T) {
	a, db, _, _ := setupNPMTwin(t)
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES ('npm:foo_bar:1.0.0', 'npm', 'foo_bar', '1.0.0', 'x', 'deadbeef', 1, ?, ?, '')`, now, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at)
		VALUES ('npm:foo_bar:1.0.0', 'QUARANTINED', 'manual quarantine', ?)`, now)
	require.NoError(t, err)

	assert.Equal(t, http.StatusForbidden, getTarball(t, a, "/foo_bar/-/foo_bar-1.0.0.tgz").Code)
	w := getTarball(t, a, "/@foo/bar/-/bar-1.0.0.tgz")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "scoped-foo-bar-tarball", w.Body.String())

	var status string
	require.NoError(t, db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = ?`, "npm:_3_foo_bar:1.0.0").Scan(&status))
	assert.Equal(t, "CLEAN", status)
}

func TestNPMAdapter_UnscopedNameInScopedNamespace_Returns400(t *testing.T) {
	a, _, _, hits := setupNPMTwin(t)
	for _, path := range []string{
		"/_3_foo_bar/-/_3_foo_bar-1.0.0.tgz",
		"/_3_foo_bar",
		"/_3_foo_bar/1.0.0",
		"/.hidden/-/.hidden-1.0.0.tgz",
	} {
		w := getTarball(t, a, path)
		assert.Equal(t, http.StatusBadRequest, w.Code, path)
	}
	assert.Equal(t, 0, *hits, "upstream must not be contacted")
}

// An orphan cache blob (no artifacts row) — e.g. the scoped package's bytes
// left under the legacy ID npm:foo_bar:<v> after migration 048 — must not be
// served nor turn into an integrity 403 for the unscoped foo_bar: it is a miss.
func TestNPMAdapter_CacheHitWithoutArtifactRow_TreatedAsMiss(t *testing.T) {
	a, db, cacheStore, hits := setupNPMTwin(t)
	orphan := filepath.Join(t.TempDir(), "foo_bar-1.0.0.tgz")
	require.NoError(t, os.WriteFile(orphan, []byte("scoped-foo-bar-tarball"), 0o600))
	require.NoError(t, cacheStore.Put(t.Context(), scanner.Artifact{
		ID: "npm:foo_bar:1.0.0", Ecosystem: scanner.EcosystemNPM, Name: "foo_bar", Version: "1.0.0",
	}, orphan))

	w := getTarball(t, a, "/foo_bar/-/foo_bar-1.0.0.tgz")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "unscoped-foo_bar-tarball", w.Body.String())
	assert.Equal(t, 1, *hits, "the orphan is a miss: upstream fetched once")

	var status string
	require.NoError(t, db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = ?`, "npm:foo_bar:1.0.0").Scan(&status))
	assert.Equal(t, "CLEAN", status)
	// Next request is a regular cache hit on the fresh blob.
	assert.Equal(t, "unscoped-foo_bar-tarball", getTarball(t, a, "/foo_bar/-/foo_bar-1.0.0.tgz").Body.String())
	assert.Equal(t, 1, *hits)
}

// seedLegacyStub mimics a migration-048 quarantine stub: legacy ID, legacy
// segment name, empty sha256, and the scoped package's blob still cached
// under the legacy key.
func seedLegacyStub(t *testing.T, db *config.GateDB, cacheStore *local.LocalCacheStore, reason string) {
	t.Helper()
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES ('npm:foo_bar:1.0.0', 'npm', 'foo_bar', '1.0.0', 'x', '', 1, ?, ?, '')`, now, now)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at)
		VALUES ('npm:foo_bar:1.0.0', 'QUARANTINED', ?, ?)`, reason, now)
	require.NoError(t, err)
	blob := filepath.Join(t.TempDir(), "foo_bar-1.0.0.tgz")
	require.NoError(t, os.WriteFile(blob, []byte("scoped-foo-bar-tarball"), 0o600))
	require.NoError(t, cacheStore.Put(t.Context(), scanner.Artifact{
		ID: "npm:foo_bar:1.0.0", Ecosystem: scanner.EcosystemNPM, Name: "foo_bar", Version: "1.0.0",
	}, blob))
}

// A soft-quarantined legacy stub must neither serve the scoped package's
// cached bytes to an unscoped request nor raise a false integrity quarantine:
// the stub's empty SHA-256 makes the blob an orphan, and the fresh fetch is a
// first download that is scanned like any other.
func TestNPMAdapter_SoftLegacyStubWithScopedBlob_RescansUnscopedBytes(t *testing.T) {
	a, db, cacheStore, hits := setupNPMTwin(t)
	seedLegacyStub(t, db, cacheStore, "soft quarantine: verdict MALICIOUS meets block threshold")

	w := getTarball(t, a, "/foo_bar/-/foo_bar-1.0.0.tgz")
	assert.NotContains(t, w.Body.String(), "scoped-foo-bar-tarball")
	assert.Equal(t, 1, *hits, "the stale blob is discarded and upstream fetched")

	var sha string
	require.NoError(t, db.QueryRow(`SELECT sha256 FROM artifacts WHERE id = 'npm:foo_bar:1.0.0'`).Scan(&sha))
	assert.NotEmpty(t, sha, "the fresh fetch records the unscoped tarball's SHA-256")
	var reason sql.NullString
	require.NoError(t, db.QueryRow(`SELECT quarantine_reason FROM artifact_status WHERE artifact_id = 'npm:foo_bar:1.0.0'`).Scan(&reason))
	assert.NotContains(t, reason.String, "integrity", "no false integrity quarantine")
	// No scanners in the fixture: the rescan is clean and supersedes the soft stub.
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Equal(t, "unscoped-foo_bar-tarball", w.Body.String())
	var status string
	require.NoError(t, db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = 'npm:foo_bar:1.0.0'`).Scan(&status))
	assert.Equal(t, "CLEAN", status)
}

// A hard-quarantined stub keeps blocking (before any download) and never
// serves the stale scoped blob.
func TestNPMAdapter_HardLegacyStubWithScopedBlob_StaysBlocked(t *testing.T) {
	a, db, cacheStore, hits := setupNPMTwin(t)
	seedLegacyStub(t, db, cacheStore, "manual quarantine")

	w := getTarball(t, a, "/foo_bar/-/foo_bar-1.0.0.tgz")
	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.NotContains(t, w.Body.String(), "scoped-foo-bar-tarball")
	assert.Equal(t, 0, *hits, "a hard quarantine refuses before the upstream fetch")
	var status, reason string
	require.NoError(t, db.QueryRow(`SELECT status, quarantine_reason FROM artifact_status WHERE artifact_id = 'npm:foo_bar:1.0.0'`).Scan(&status, &reason))
	assert.Equal(t, "QUARANTINED", status)
	assert.Equal(t, "manual quarantine", reason)
}
