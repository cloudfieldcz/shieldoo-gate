package local_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Compile-time interface check.
var _ cache.CacheStore = (*local.LocalCacheStore)(nil)

func newTestStore(t *testing.T) (*local.LocalCacheStore, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := local.NewLocalCacheStore(dir, 10)
	require.NoError(t, err)
	return store, dir
}

func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "artifact-")
	require.NoError(t, err)
	_, err = f.WriteString(content)
	require.NoError(t, err)
	require.NoError(t, f.Close())
	return f.Name()
}

func TestLocalCacheStore_PutGet_RoundTrip(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	src := writeTempFile(t, "hello artifact")

	artifact := scanner.Artifact{
		ID:        "pypi:requests:2.31.0",
		Ecosystem: scanner.EcosystemPyPI,
		Name:      "requests",
		Version:   "2.31.0",
		LocalPath: src,
	}

	err := store.Put(ctx, artifact, src)
	require.NoError(t, err)

	gotPath, err := store.Get(ctx, artifact.ID)
	require.NoError(t, err)

	data, err := os.ReadFile(gotPath)
	require.NoError(t, err)
	assert.Equal(t, "hello artifact", string(data))
}

func TestLocalCacheStore_Get_NotFound(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	_, err := store.Get(ctx, "pypi:nonexistent:1.0.0")
	assert.ErrorIs(t, err, cache.ErrNotFound)
}

func TestLocalCacheStore_Delete_RemovesFile(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	src := writeTempFile(t, "to be deleted")
	artifact := scanner.Artifact{
		ID:        "npm:lodash:4.17.21",
		Ecosystem: scanner.EcosystemNPM,
		Name:      "lodash",
		Version:   "4.17.21",
		LocalPath: src,
	}

	require.NoError(t, store.Put(ctx, artifact, src))

	// Verify it exists.
	_, err := store.Get(ctx, artifact.ID)
	require.NoError(t, err)

	require.NoError(t, store.Delete(ctx, artifact.ID))

	_, err = store.Get(ctx, artifact.ID)
	assert.ErrorIs(t, err, cache.ErrNotFound)
}

func TestLocalCacheStore_StoragePath_CorrectLayout(t *testing.T) {
	basePath := t.TempDir()
	store, err := local.NewLocalCacheStore(basePath, 10)
	require.NoError(t, err)

	ctx := context.Background()

	src := writeTempFile(t, "content")
	artifact := scanner.Artifact{
		ID:        "pypi:requests:2.31.0",
		Ecosystem: scanner.EcosystemPyPI,
		Name:      "requests",
		Version:   "2.31.0",
		LocalPath: src,
	}
	require.NoError(t, store.Put(ctx, artifact, src))

	expected := filepath.Join(basePath, "pypi", "requests", "2.31.0")
	entries, err := os.ReadDir(expected)
	require.NoError(t, err, "expected directory %s to exist", expected)
	assert.NotEmpty(t, entries, "expected at least one file in version directory")
}

func TestLocalCacheStore_PathTraversal_Rejected(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	src := writeTempFile(t, "evil")
	artifact := scanner.Artifact{
		ID:        "pypi:../evil:1.0.0",
		Ecosystem: scanner.EcosystemPyPI,
		Name:      "../evil",
		Version:   "1.0.0",
		LocalPath: src,
	}

	err := store.Put(ctx, artifact, src)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid")
}

// Get applies the same encodeSegment guard as Put. Defense in depth — keeps
// future callers that feed stored artifact IDs back into the cache (e.g. the
// docker_manifest_meta backfill) from being smuggled into arbitrary file reads
// if a future writer ever forgets to validate.
func TestLocalCacheStore_Get_RejectsPathTraversal_DotDotInName(t *testing.T) {
	store, _ := newTestStore(t)
	_, err := store.Get(context.Background(), "pypi:../evil:1.0.0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid")
}

func TestLocalCacheStore_Get_RejectsPathTraversal_AbsolutePath(t *testing.T) {
	store, _ := newTestStore(t)
	// "/etc" starts with "/" -> empty path element, rejected by ArtifactKeySegments.
	_, err := store.Get(context.Background(), "pypi:/etc/passwd:1.0.0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid")
}

func TestLocalCacheStore_Get_RejectsPathTraversal_BackslashInVersion(t *testing.T) {
	store, _ := newTestStore(t)
	_, err := store.Get(context.Background(), "pypi:evil:1.0.0\\..\\..")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid")
}

func TestLocalCacheStore_Get_RejectsPathTraversal_NullByte(t *testing.T) {
	store, _ := newTestStore(t)
	_, err := store.Get(context.Background(), "pypi:evil:1.0.0\x00")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid")
}

// Delete applies the same encodeSegment guard as Get/Put, so a future caller
// that passes an unvalidated artifact ID cannot turn RemoveAll into a traversal
// sink that wipes directories outside the cache root.
func TestLocalCacheStore_Delete_RejectsPathTraversal_DotDotInName(t *testing.T) {
	store, _ := newTestStore(t)
	err := store.Delete(context.Background(), "pypi:../evil:1.0.0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid")
}

func TestLocalCacheStore_Delete_RejectsPathTraversal_AbsolutePath(t *testing.T) {
	store, _ := newTestStore(t)
	err := store.Delete(context.Background(), "pypi:/etc:1.0.0")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid")
}

func TestLocalCacheStore_Delete_RejectsPathTraversal_BackslashInVersion(t *testing.T) {
	store, _ := newTestStore(t)
	err := store.Delete(context.Background(), "pypi:evil:1.0.0\\..\\..")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid")
}

func TestLocalCacheStore_Delete_RejectsPathTraversal_TraversalInFilename(t *testing.T) {
	store, _ := newTestStore(t)
	// 4-segment ID: the filename component must also be validated.
	err := store.Delete(context.Background(), "docker:img:1.0.0:../../escape")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid")
}

func TestLocalCacheStore_Stats(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	stats, err := store.Stats(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(0), stats.TotalItems)
	assert.Equal(t, int64(0), stats.TotalBytes)
	assert.NotNil(t, stats.ByEcosystem)
}

func TestLocalCacheStore_PutGet_FourSegmentID(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()
	src := writeTempFile(t, "linux wheel content")

	artifact := scanner.Artifact{
		ID:        "pypi:cffi:2.0.0:cffi-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
		Ecosystem: scanner.EcosystemPyPI,
		Name:      "cffi",
		Version:   "2.0.0",
		LocalPath: src,
	}

	err := store.Put(ctx, artifact, src)
	require.NoError(t, err)

	gotPath, err := store.Get(ctx, artifact.ID)
	require.NoError(t, err)

	data, err := os.ReadFile(gotPath)
	require.NoError(t, err)
	assert.Equal(t, "linux wheel content", string(data))
}

func TestLocalCacheStore_DifferentPlatforms_SeparateEntries(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	linuxSrc := writeTempFile(t, "linux wheel")
	macSrc := writeTempFile(t, "macos wheel")

	linuxArtifact := scanner.Artifact{
		ID:        "pypi:cffi:2.0.0:cffi-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
		Ecosystem: scanner.EcosystemPyPI, Name: "cffi", Version: "2.0.0",
	}
	macArtifact := scanner.Artifact{
		ID:        "pypi:cffi:2.0.0:cffi-2.0.0-cp312-cp312-macosx_11_0_arm64.whl",
		Ecosystem: scanner.EcosystemPyPI, Name: "cffi", Version: "2.0.0",
	}

	require.NoError(t, store.Put(ctx, linuxArtifact, linuxSrc))
	require.NoError(t, store.Put(ctx, macArtifact, macSrc))

	linuxPath, err := store.Get(ctx, linuxArtifact.ID)
	require.NoError(t, err)
	macPath, err := store.Get(ctx, macArtifact.ID)
	require.NoError(t, err)

	linuxData, _ := os.ReadFile(linuxPath)
	macData, _ := os.ReadFile(macPath)

	assert.Equal(t, "linux wheel", string(linuxData))
	assert.Equal(t, "macos wheel", string(macData))
	assert.NotEqual(t, linuxPath, macPath)
}

func TestLocalCacheStore_Delete_FourSegment_OnlyDeletesTarget(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	linuxSrc := writeTempFile(t, "linux wheel")
	macSrc := writeTempFile(t, "macos wheel")

	linuxArtifact := scanner.Artifact{
		ID:        "pypi:cffi:2.0.0:cffi-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
		Ecosystem: scanner.EcosystemPyPI, Name: "cffi", Version: "2.0.0",
	}
	macArtifact := scanner.Artifact{
		ID:        "pypi:cffi:2.0.0:cffi-2.0.0-cp312-cp312-macosx_11_0_arm64.whl",
		Ecosystem: scanner.EcosystemPyPI, Name: "cffi", Version: "2.0.0",
	}

	require.NoError(t, store.Put(ctx, linuxArtifact, linuxSrc))
	require.NoError(t, store.Put(ctx, macArtifact, macSrc))

	require.NoError(t, store.Delete(ctx, linuxArtifact.ID))

	_, err := store.Get(ctx, linuxArtifact.ID)
	assert.ErrorIs(t, err, cache.ErrNotFound)

	_, err = store.Get(ctx, macArtifact.ID)
	assert.NoError(t, err)
}

func TestLocalCacheStore_List_FourSegment_ReturnsFullID(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()

	linuxSrc := writeTempFile(t, "linux wheel")
	macSrc := writeTempFile(t, "macos wheel")
	npmSrc := writeTempFile(t, "npm tarball")

	require.NoError(t, store.Put(ctx, scanner.Artifact{
		ID:        "pypi:cffi:2.0.0:cffi-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl",
		Ecosystem: scanner.EcosystemPyPI, Name: "cffi", Version: "2.0.0",
	}, linuxSrc))
	require.NoError(t, store.Put(ctx, scanner.Artifact{
		ID:        "pypi:cffi:2.0.0:cffi-2.0.0-cp312-cp312-macosx_11_0_arm64.whl",
		Ecosystem: scanner.EcosystemPyPI, Name: "cffi", Version: "2.0.0",
	}, macSrc))
	require.NoError(t, store.Put(ctx, scanner.Artifact{
		ID: "npm:lodash:4.17.21", Ecosystem: scanner.EcosystemNPM, Name: "lodash", Version: "4.17.21",
	}, npmSrc))

	ids, err := store.List(ctx, cache.CacheFilter{})
	require.NoError(t, err)

	assert.Len(t, ids, 3)
	assert.Contains(t, ids, "pypi:cffi:2.0.0:cffi-2.0.0-cp312-cp312-manylinux_2_17_x86_64.whl")
	assert.Contains(t, ids, "pypi:cffi:2.0.0:cffi-2.0.0-cp312-cp312-macosx_11_0_arm64.whl")
	assert.Contains(t, ids, "npm:lodash:4.17.21")
}

// Maven ids carry a colon inside the coordinate name
// (maven:group:artifact:version, Name "group:artifact"); Put must store the
// artifact where Get looks for it (#402).
func TestLocalCacheStore_PutGet_MavenID_RoundTrip(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()
	src := writeTempFile(t, "maven jar")

	for _, artifact := range []scanner.Artifact{
		{ID: "maven:org.slf4j:slf4j-api:2.0.13", Ecosystem: scanner.EcosystemMaven, Name: "org.slf4j:slf4j-api", Version: "2.0.13"},
		{ID: "maven__private:com.mycompany:lib:1.0.0", Ecosystem: scanner.Ecosystem("maven__private"), Name: "com.mycompany:lib", Version: "1.0.0"},
	} {
		require.NoError(t, store.Put(ctx, artifact, src), artifact.ID)

		gotPath, err := store.Get(ctx, artifact.ID)
		require.NoError(t, err, artifact.ID)
		data, err := os.ReadFile(gotPath)
		require.NoError(t, err)
		assert.Equal(t, "maven jar", string(data))

		ids, err := store.List(ctx, cache.CacheFilter{})
		require.NoError(t, err)
		assert.Contains(t, ids, artifact.ID)
	}
}

// Two files of one Maven GAV are cached separately; the legacy GAV ID
// (maven:g:a:v) neither finds nor deletes them (#411).
func TestLocalCacheStore_MavenFilesOfOneGAV_SeparateAndNotUnderLegacyID(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()
	jar := scanner.Artifact{ID: "maven:g:a:1.0:a-1.0.jar", Ecosystem: scanner.EcosystemMaven, Name: "g:a", Version: "1.0"}
	sources := scanner.Artifact{ID: "maven:g:a:1.0:a-1.0-sources.jar", Ecosystem: scanner.EcosystemMaven, Name: "g:a", Version: "1.0"}
	require.NoError(t, store.Put(ctx, jar, writeTempFile(t, "main jar")))
	require.NoError(t, store.Put(ctx, sources, writeTempFile(t, "sources jar")))

	for id, want := range map[string]string{jar.ID: "main jar", sources.ID: "sources jar"} {
		p, err := store.Get(ctx, id)
		require.NoError(t, err, id)
		data, err := os.ReadFile(p)
		require.NoError(t, err)
		assert.Equal(t, want, string(data), id)
	}

	_, err := store.Get(ctx, "maven:g:a:1.0")
	assert.ErrorIs(t, err, cache.ErrNotFound, "legacy GAV ID must not resolve to a per-file artifact")

	require.NoError(t, store.Delete(ctx, "maven:g:a:1.0"))
	require.NoError(t, store.Delete(ctx, jar.ID))
	_, err = store.Get(ctx, jar.ID)
	assert.ErrorIs(t, err, cache.ErrNotFound)
	_, err = store.Get(ctx, sources.ID)
	assert.NoError(t, err, "deleting the legacy GAV ID or the jar must keep the sources jar")
}

func TestLocalCacheStore_Delete_ThreeSegment_KeepsNestedFourSegment(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()
	short := scanner.Artifact{ID: "pypi:cffi:2.0.0", Ecosystem: scanner.EcosystemPyPI, Name: "cffi", Version: "2.0.0"}
	long := scanner.Artifact{ID: "pypi:cffi:2.0.0:cffi-2.0.0.tar.gz", Ecosystem: scanner.EcosystemPyPI, Name: "cffi", Version: "2.0.0"}
	require.NoError(t, store.Put(ctx, short, writeTempFile(t, "short")))
	require.NoError(t, store.Put(ctx, long, writeTempFile(t, "long")))

	require.NoError(t, store.Delete(ctx, short.ID))
	_, err := store.Get(ctx, short.ID)
	assert.ErrorIs(t, err, cache.ErrNotFound)
	_, err = store.Get(ctx, long.ID)
	assert.NoError(t, err)
}

func TestLocalCacheStore_TraversalSegmentInLongID_Rejected(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()
	_, err := store.Get(ctx, "maven:g:a:1.0:..")
	assert.Error(t, err)
	assert.Error(t, store.Delete(ctx, "maven:g:a:1.0:.."))
	err = store.Put(ctx, scanner.Artifact{ID: "maven:g:a:1.0:../../x", Name: "g:a", Version: "1.0"}, writeTempFile(t, "x"))
	assert.Error(t, err)
}

// #413: Go module paths contain '/', Go versions may carry "+incompatible"
// and PyPI local versions "+local". All of them must round-trip.
func TestLocalCacheStore_PutGet_GoModuleAndPlusVersions_RoundTrip(t *testing.T) {
	store, base := newTestStore(t)
	ctx := context.Background()
	ids := []string{
		"go:github.com/stretchr/testify:v1.9.0",
		"go:github.com/docker/docker:v20.10.0+incompatible",
		"go__corp:github.com/Azure/azure-sdk-for-go:v68.0.0+incompatible",
		"pypi:torch:2.1.0+cu121",
		"pypi:torch:2.1.0+cu121:torch-2.1.0+cu121-cp311-cp311-linux_x86_64.whl",
	}
	for _, id := range ids {
		src := writeTempFile(t, "content of "+id)
		require.NoError(t, store.Put(ctx, scanner.Artifact{ID: id}, src), id)
	}
	for _, id := range ids {
		p, err := store.Get(ctx, id)
		require.NoError(t, err, id)
		assert.True(t, strings.HasPrefix(p, base+string(filepath.Separator)), "path %q escapes cache root", p)
		data, err := os.ReadFile(p)
		require.NoError(t, err)
		assert.Equal(t, "content of "+id, string(data))
	}
	// The module path is one directory, not three.
	_, err := os.Stat(filepath.Join(base, "go", "github.com%2fstretchr%2ftestify", "v1.9.0"))
	require.NoError(t, err)

	listed, err := store.List(ctx, cache.CacheFilter{Ecosystem: "go"})
	require.NoError(t, err)
	assert.ElementsMatch(t, ids[:2], listed)

	listed, err = store.List(ctx, cache.CacheFilter{Name: "github.com/stretchr/testify"})
	require.NoError(t, err)
	assert.Equal(t, []string{ids[0]}, listed)

	require.NoError(t, store.Delete(ctx, ids[1]))
	_, err = store.Get(ctx, ids[1])
	assert.ErrorIs(t, err, cache.ErrNotFound)
	_, err = store.Get(ctx, ids[0])
	assert.NoError(t, err)
}

// Module paths that differ only by case are different modules; they must not
// share a directory even on a case-insensitive filesystem.
func TestLocalCacheStore_CaseOnlyDifference_SeparateEntries(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()
	a, b := "go:github.com/Azure/x:v1.0.0", "go:github.com/azure/x:v1.0.0"
	require.NoError(t, store.Put(ctx, scanner.Artifact{ID: a}, writeTempFile(t, "upper")))
	require.NoError(t, store.Put(ctx, scanner.Artifact{ID: b}, writeTempFile(t, "lower")))
	pa, err := store.Get(ctx, a)
	require.NoError(t, err)
	pb, err := store.Get(ctx, b)
	require.NoError(t, err)
	da, _ := os.ReadFile(pa)
	db, _ := os.ReadFile(pb)
	assert.Equal(t, "upper", string(da))
	assert.Equal(t, "lower", string(db))
}

// '+' and a literal "%2b" in an ID are different IDs and must stay apart.
func TestLocalCacheStore_PlusVsEncodedLiteral_NoCollision(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()
	require.NoError(t, store.Put(ctx, scanner.Artifact{ID: "pypi:x:1.0+a"}, writeTempFile(t, "plus")))
	_, err := store.Get(ctx, "pypi:x:1.0%2ba")
	assert.ErrorIs(t, err, cache.ErrNotFound)
	_, err = store.Get(ctx, "pypi:x:1.0%2Ba")
	assert.ErrorIs(t, err, cache.ErrNotFound)
}

func TestLocalCacheStore_GoTraversalAttempts_Rejected(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()
	for _, id := range []string{
		"go:github.com/../../etc:v1.0.0",
		"go:../../etc/passwd:v1.0.0",
		"go:/etc/passwd:v1.0.0",
		"go:github.com/x/..:v1.0.0",
		"go:github.com//x:v1.0.0",
		"go:github.com/x:v1.0.0/../../..",
		"go:github.com\\..\\..\\x:v1.0.0",
	} {
		_, err := store.Get(ctx, id)
		assert.Error(t, err, id)
		assert.Error(t, store.Delete(ctx, id), id)
		assert.Error(t, store.Put(ctx, scanner.Artifact{ID: id}, writeTempFile(t, "x")), id)
	}
}

func TestLocalCacheStore_PutGet_LongUppercaseModulePath_RoundTrip(t *testing.T) {
	store, _ := newTestStore(t)
	ctx := context.Background()
	id := "go:github.com/" + strings.Repeat("A", 90) + ":v1.0.0"
	require.NoError(t, store.Put(ctx, scanner.Artifact{ID: id}, writeTempFile(t, "long")))
	p, err := store.Get(ctx, id)
	require.NoError(t, err)
	data, _ := os.ReadFile(p)
	assert.Equal(t, "long", string(data))
}
