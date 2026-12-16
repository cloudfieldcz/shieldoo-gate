package versiondiff

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	pb "github.com/cloudfieldcz/shieldoo-gate/internal/scanner/guarddog/proto"
)

func seedMavenFile(t *testing.T, db *config.GateDB, id, version, sha string, age time.Duration) {
	t.Helper()
	ts := time.Now().UTC().Add(-age)
	_, err := db.Exec(
		`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		 VALUES (?, 'maven', 'g:a', ?, '', ?, 100, ?, ?, '')`, id, version, sha, ts, ts)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status) VALUES (?, 'CLEAN')`, id)
	require.NoError(t, err)
}

// A Maven file is diffed only against an earlier file of the same kind
// (classifier + extension): a -sources.jar against the previous version's
// -sources.jar, never against the main jar of its own version (#411).
func TestScan_MavenSourcesJar_DiffsAgainstPreviousSourcesNotMainJar(t *testing.T) {
	prevSources := []byte("previous sources")
	prevSHA := sha256Hex(prevSources)
	mb := &mockBridge{
		scanFn: func(_ context.Context, req *pb.DiffScanRequest) (*pb.DiffScanResponse, error) {
			assert.Equal(t, prevSHA, req.PreviousPathSha256)
			return &pb.DiffScanResponse{Verdict: "CLEAN", Confidence: 0.6, ModelUsed: "m"}, nil
		},
	}
	sock := startMockBridge(t, mb)
	db := newTestDB(t)
	cs := newFakeCache(t, map[string][]byte{
		"maven:g:a:1.0:a-1.0-sources.jar": prevSources,
		"maven:g:a:1.1:a-1.1.jar":         []byte("main jar 1.1"),
	})
	seedMavenFile(t, db, "maven:g:a:1.0:a-1.0-sources.jar", "1.0", prevSHA, time.Hour)
	seedMavenFile(t, db, "maven:g:a:1.1:a-1.1.jar", "1.1", sha256Hex([]byte("main jar 1.1")), time.Minute)
	seedMavenFile(t, db, "maven:g:a:1.1:a-1.1-sources.jar", "1.1", "newsha", 0)

	s, _ := NewVersionDiffScanner(db, cs, defaultCfg(sock))
	defer s.Close()
	res, err := s.Scan(context.Background(), scanner.Artifact{
		ID: "maven:g:a:1.1:a-1.1-sources.jar", Ecosystem: scanner.EcosystemMaven, Name: "g:a", Version: "1.1", SHA256: "newsha",
	})
	require.NoError(t, err)
	assert.Equal(t, scanner.VerdictClean, res.Verdict)
	assert.Equal(t, int32(1), mb.calls.Load())
}

func TestScan_MavenOnlyOtherKindPrevious_ReturnsCleanWithoutBridge(t *testing.T) {
	mb := &mockBridge{}
	sock := startMockBridge(t, mb)
	db := newTestDB(t)
	cs := newFakeCache(t, map[string][]byte{"maven:g:a:1.1:a-1.1.jar": []byte("main jar")})
	seedMavenFile(t, db, "maven:g:a:1.1:a-1.1.jar", "1.1", sha256Hex([]byte("main jar")), time.Minute)
	seedMavenFile(t, db, "maven:g:a:1.0:a-1.0", "1.0", "legacysha", time.Hour) // legacy GAV ID: unknown kind

	s, _ := NewVersionDiffScanner(db, cs, defaultCfg(sock))
	defer s.Close()
	res, err := s.Scan(context.Background(), scanner.Artifact{
		ID: "maven:g:a:1.1:a-1.1-sources.jar", Ecosystem: scanner.EcosystemMaven, Name: "g:a", Version: "1.1", SHA256: "newsha",
	})
	require.NoError(t, err)
	assert.Equal(t, scanner.VerdictClean, res.Verdict)
	assert.Equal(t, int32(0), mb.calls.Load(), "no same-kind previous file, nothing to diff")
}

// Within the candidate window a same-kind file without a cache object is
// skipped: the next older same-kind file with a cached blob is the baseline,
// instead of returning CLEAN without a diff.
func TestScan_MavenNewestBaselineNotCached_UsesNextCachedSameKind(t *testing.T) {
	prev := []byte("1.0 sources")
	prevSHA := sha256Hex(prev)
	mb := &mockBridge{
		scanFn: func(_ context.Context, req *pb.DiffScanRequest) (*pb.DiffScanResponse, error) {
			assert.Equal(t, prevSHA, req.PreviousPathSha256)
			return &pb.DiffScanResponse{Verdict: "CLEAN", Confidence: 0.6, ModelUsed: "m"}, nil
		},
	}
	sock := startMockBridge(t, mb)
	db := newTestDB(t)
	cs := newFakeCache(t, map[string][]byte{"maven:g:a:1.0:a-1.0-sources.jar": prev})
	seedMavenFile(t, db, "maven:g:a:1.0:a-1.0-sources.jar", "1.0", prevSHA, 2*time.Hour)
	seedMavenFile(t, db, "maven:g:a:1.1:a-1.1-sources.jar", "1.1", "uncached", time.Hour) // row, no cache object
	seedMavenFile(t, db, "maven:g:a:1.2:a-1.2-sources.jar", "1.2", "newsha", 0)

	s, _ := NewVersionDiffScanner(db, cs, defaultCfg(sock))
	defer s.Close()
	res, err := s.Scan(context.Background(), scanner.Artifact{
		ID: "maven:g:a:1.2:a-1.2-sources.jar", Ecosystem: scanner.EcosystemMaven, Name: "g:a", Version: "1.2", SHA256: "newsha",
	})
	require.NoError(t, err)
	assert.Equal(t, scanner.VerdictClean, res.Verdict)
	assert.Equal(t, int32(1), mb.calls.Load(), "the cached 1.0 sources jar is the baseline")
}
