package maven_test

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/maven"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

const (
	gavDir     = "/org/example/lib/1.0.0/"
	jarFile    = "lib-1.0.0.jar"
	sourcesJar = "lib-1.0.0-sources.jar"
	jarID      = "maven:org.example:lib:1.0.0:" + jarFile
	sourcesID  = "maven:org.example:lib:1.0.0:" + sourcesJar
)

// gavUpstream serves two different files of one GAV and counts fetches.
func gavUpstream(t *testing.T) (*httptest.Server, func(string) int) {
	t.Helper()
	var mu sync.Mutex
	hits := map[string]int{}
	bodies := map[string]string{
		gavDir + jarFile:    "PK\x03\x04main-jar-bytes",
		gavDir + sourcesJar: "PK\x03\x04sources-jar-bytes-differ",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, func(p string) int { mu.Lock(); defer mu.Unlock(); return hits[p] }
}

func fetch(t *testing.T, a *maven.MavenAdapter, p string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
	return rec
}

// Two files of one GAV get their own artifact ID, row, verdict and cache
// slot; a cached main jar is never served for a -sources request (#411).
func TestMavenAdapter_TwoFilesOfOneGAV_DistinctIDsAndCacheSlots(t *testing.T) {
	up, hits := gavUpstream(t)
	a := newMultiIndexMaven(t, up.URL, nil)

	rec := fetch(t, a, gavDir+jarFile)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "PK\x03\x04main-jar-bytes", rec.Body.String())

	rec = fetch(t, a, gavDir+sourcesJar)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, "PK\x03\x04sources-jar-bytes-differ", rec.Body.String(), "sources request must get the sources bytes")

	// Second round is served from the cache, each file from its own slot.
	rec = fetch(t, a, gavDir+sourcesJar)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "PK\x03\x04sources-jar-bytes-differ", rec.Body.String())
	rec = fetch(t, a, gavDir+jarFile)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "PK\x03\x04main-jar-bytes", rec.Body.String())
	assert.Equal(t, 1, hits(gavDir+jarFile), "jar must be a cache hit the second time")
	assert.Equal(t, 1, hits(gavDir+sourcesJar), "sources must be a cache hit the second time")

	for _, id := range []string{jarID, sourcesID} {
		st, err := adapter.GetArtifactStatus(a.DB(), id)
		require.NoError(t, err)
		require.NotNil(t, st, id)
		assert.Equal(t, model.StatusClean, st.Status, id)
	}
	var shas []string
	require.NoError(t, a.DB().Select(&shas, `SELECT sha256 FROM artifacts WHERE name = ? ORDER BY id`, "org.example:lib"))
	require.Len(t, shas, 2)
	assert.NotEqual(t, shas[0], shas[1])
}

// A quarantine of one file blocks only that file; the other file of the GAV
// is still served, from upstream and from the cache (#411).
func TestMavenAdapter_QuarantineOfOneFile_DoesNotAffectSibling(t *testing.T) {
	up, _ := gavUpstream(t)
	a := newMultiIndexMaven(t, up.URL, nil)
	require.Equal(t, http.StatusOK, fetch(t, a, gavDir+jarFile).Code)

	_, err := a.DB().Exec(`UPDATE artifact_status SET status = ?, quarantine_reason = ?, quarantined_at = ? WHERE artifact_id = ?`,
		string(model.StatusQuarantined), model.HardQuarantinePrefixManual+": test", time.Now().UTC(), jarID)
	require.NoError(t, err)

	assert.Equal(t, http.StatusForbidden, fetch(t, a, gavDir+jarFile).Code)
	rec := fetch(t, a, gavDir+sourcesJar)
	require.Equal(t, http.StatusOK, rec.Code, "the sources jar has its own verdict")
	assert.Equal(t, "PK\x03\x04sources-jar-bytes-differ", rec.Body.String())
	assert.Equal(t, http.StatusOK, fetch(t, a, gavDir+sourcesJar).Code, "sources cache hit")
	assert.Equal(t, http.StatusForbidden, fetch(t, a, gavDir+jarFile).Code)

	st, err := adapter.GetArtifactStatus(a.DB(), sourcesID)
	require.NoError(t, err)
	require.NotNil(t, st)
	assert.Equal(t, model.StatusClean, st.Status)
}

func seedLegacyGAV(t *testing.T, a *maven.MavenAdapter, reason string) {
	t.Helper()
	now := time.Now().UTC()
	_, err := a.DB().Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES ('maven:org.example:lib:1.0.0', 'maven', 'org.example:lib', '1.0.0', '', 'legacysha', 1, ?, ?, '')`, now, now)
	require.NoError(t, err)
	_, err = a.DB().Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES ('maven:org.example:lib:1.0.0', 'QUARANTINED', ?, ?)`, reason, now)
	require.NoError(t, err)
}

// A hard quarantine on a legacy GAV row (written before per-file IDs) keeps
// blocking every file of that GAV: the legacy row cannot say which file it
// meant, so the gate fails closed (#411).
func TestMavenAdapter_LegacyGAVHardQuarantine_BlocksEveryFile(t *testing.T) {
	up, hits := gavUpstream(t)
	a := newMultiIndexMaven(t, up.URL, nil)
	seedLegacyGAV(t, a, model.HardQuarantinePrefixManual+": legacy")

	assert.Equal(t, http.StatusForbidden, fetch(t, a, gavDir+jarFile).Code)
	assert.Equal(t, http.StatusForbidden, fetch(t, a, gavDir+sourcesJar).Code)
	assert.Equal(t, 0, hits(gavDir+jarFile)+hits(gavDir+sourcesJar), "blocked before any upstream download")

	// The audit row names the requested file, not the GAV row.
	type row struct {
		ArtifactID string `db:"artifact_id"`
		Reason     string `db:"reason"`
		Metadata   string `db:"metadata_json"`
	}
	var rows []row
	require.NoError(t, a.DB().Select(&rows, `SELECT artifact_id, reason, COALESCE(metadata_json, '') AS metadata_json
		FROM audit_log WHERE event_type = ? ORDER BY id`, string(model.EventBlocked)))
	require.Len(t, rows, 2)
	for i, id := range []string{jarID, sourcesID} {
		assert.Equal(t, id, rows[i].ArtifactID)
		assert.Equal(t, adapter.GAVRefusalHardQuarantine, rows[i].Reason)
		assert.JSONEq(t, `{"quarantined_artifact_id":"maven:org.example:lib:1.0.0"}`, rows[i].Metadata)
	}
}

func TestMavenAdapter_LegacyGAVSoftQuarantine_DoesNotBlockFiles(t *testing.T) {
	up, _ := gavUpstream(t)
	a := newMultiIndexMaven(t, up.URL, nil)
	seedLegacyGAV(t, a, "soft quarantine: legacy verdict")

	assert.Equal(t, http.StatusOK, fetch(t, a, gavDir+jarFile).Code)
	assert.Equal(t, http.StatusOK, fetch(t, a, gavDir+sourcesJar).Code)
}

// A version-scoped manual quarantine (POST /artifacts/{id}/quarantine with
// scope=version) writes a hard quarantine on a synthetic GAV row; it blocks
// files that are already cached, on GET and HEAD (#411).
func TestMavenAdapter_VersionScopedQuarantine_BlocksCachedFiles(t *testing.T) {
	up, _ := gavUpstream(t)
	a := newMultiIndexMaven(t, up.URL, nil)
	require.Equal(t, http.StatusOK, fetch(t, a, gavDir+jarFile).Code)
	require.Equal(t, http.StatusOK, fetch(t, a, gavDir+sourcesJar).Code)

	now := time.Now().UTC()
	_, err := a.DB().Exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		VALUES ('maven:org.example:lib:1.0.0', 'maven', 'org.example:lib', '1.0.0', '', '', 0, ?, ?, '')`, now, now)
	require.NoError(t, err)
	_, err = a.DB().Exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES ('maven:org.example:lib:1.0.0', 'QUARANTINED', ?, ?)`,
		model.HardQuarantinePrefixManual+" via API (all files of the version)", now)
	require.NoError(t, err)

	for _, f := range []string{jarFile, sourcesJar} {
		assert.Equal(t, http.StatusForbidden, fetch(t, a, gavDir+f).Code, f)
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, gavDir+f, nil))
		assert.NotEqual(t, http.StatusOK, rec.Code, "HEAD %s must not succeed", f)
	}
}

// A GAV hard quarantine written while a request waits for the file's artifact
// lock (before the download) still refuses that request: the gate re-checks
// the GAV row under the lock.
func TestMavenAdapter_GAVHardQuarantineWhileWaitingForLock_Returns403(t *testing.T) {
	up, hits := gavUpstream(t)
	a := newMultiIndexMaven(t, up.URL, nil)

	unlock := adapter.ArtifactLocker.Lock(jarID)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- fetch(t, a, gavDir+jarFile) }()
	// Let the request pass the unlocked checks and block on the lock.
	time.Sleep(200 * time.Millisecond)
	seedLegacyGAV(t, a, model.HardQuarantinePrefixManual+" via API (all files of the version)")
	unlock()

	rec := <-done
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, 0, hits(gavDir+jarFile), "refused before the upstream download")
}
