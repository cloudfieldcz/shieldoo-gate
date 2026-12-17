package component_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

func TestPackageRefFromPURL_KnownEcosystems_MapsToArtifactShape(t *testing.T) {
	cases := []struct {
		purl string
		want component.PackageRef
	}{
		{"pkg:pypi/Django_Rest.framework@3.15.1", component.PackageRef{Ecosystem: "pypi", Name: "django-rest-framework", Version: "3.15.1"}},
		{"pkg:npm/lodash@4.17.21", component.PackageRef{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}},
		{"pkg:npm/%40types/node@20.1.0", component.PackageRef{Ecosystem: "npm", Name: "@types/node", Version: "20.1.0"}},
		{"pkg:maven/org.apache.commons/commons-lang3@3.14.0?type=jar", component.PackageRef{Ecosystem: "maven", Name: "org.apache.commons:commons-lang3", Version: "3.14.0"}},
		{"pkg:nuget/Newtonsoft.Json@13.0.3", component.PackageRef{Ecosystem: "nuget", Name: "newtonsoft.json", Version: "13.0.3"}},
		{"pkg:gem/rails@7.1.0", component.PackageRef{Ecosystem: "rubygems", Name: "rails", Version: "7.1.0"}},
		{"pkg:golang/github.com/Sirupsen/logrus@v1.9.3#sub", component.PackageRef{Ecosystem: "go", Name: "github.com/sirupsen/logrus", Version: "v1.9.3"}},
		{"pkg:golang/golang.org/x/text@v0.14.0", component.PackageRef{Ecosystem: "go", Name: "golang.org/x/text", Version: "v0.14.0"}},
	}
	for _, tc := range cases {
		got, ok := component.PackageRefFromPURL(tc.purl)
		require.True(t, ok, tc.purl)
		assert.Equal(t, tc.want, got, tc.purl)
	}
}

func TestPackageRefFromPURL_UnsupportedOrInvalid_ReturnsFalse(t *testing.T) {
	for _, p := range []string{
		"",
		"not-a-purl",
		"pkg:deb/debian/openssl@3.0.11",
		"pkg:oci/alpine@sha256%3Aabc",
		"pkg:pypi/requests",         // no version
		"pkg:maven/commons-lang3@1", // no namespace
		"pkg:npm/%zz@1",             // bad escape
	} {
		_, ok := component.PackageRefFromPURL(p)
		assert.False(t, ok, p)
	}
}

func TestNormalizePackageRef_ArtifactRow_MatchesPURLKey(t *testing.T) {
	assert.Equal(t,
		component.PackageRef{Ecosystem: "nuget", Name: "newtonsoft.json", Version: "13.0.3"},
		component.NormalizePackageRef("nuget", "Newtonsoft.Json", "13.0.3"))
	assert.Equal(t,
		component.PackageRef{Ecosystem: "pypi", Name: "zope-interface", Version: "6.0"},
		component.NormalizePackageRef("pypi", "zope.interface", "6.0"))
}

func TestPackageRefsFromSBOM_MixedComponents_DedupesAndSkipsUnknown(t *testing.T) {
	body := []byte(`{"bomFormat":"CycloneDX","components":[
		{"type":"library","name":"requests","version":"2.31.0","purl":"pkg:pypi/requests@2.31.0"},
		{"type":"library","name":"requests","version":"2.31.0","purl":"pkg:pypi/Requests@2.31.0"},
		{"type":"library","name":"openssl","version":"3.0.11","purl":"pkg:deb/debian/openssl@3.0.11"},
		{"type":"library","name":"noversion","purl":"pkg:npm/noversion"}
	]}`)
	refs, err := component.PackageRefsFromSBOM(body)
	require.NoError(t, err)
	assert.Equal(t, []component.PackageRef{{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"}}, refs)
}

func TestPackageRefsFromSBOM_NotCycloneDX_ReturnsError(t *testing.T) {
	_, err := component.PackageRefsFromSBOM([]byte(`{"spdxVersion":"SPDX-2.3"}`))
	assert.Error(t, err)
}

// seedComponent inserts an enabled component under the default project.
func seedComponent(t *testing.T, db *config.GateDB, name string, enabled bool) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (1, ?, 'pypi', ?)`, name, enabled)
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

func TestStoreReplaceComponentPackages_SecondCall_ReplacesInventory(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)
	cid := seedComponent(t, db, "api", true)

	require.NoError(t, replaceInventory(t, db, store, cid, []component.PackageRef{
		{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"},
		{Ecosystem: "pypi", Name: "flask", Version: "3.0.0"},
	}))
	require.NoError(t, replaceInventory(t, db, store, cid, []component.PackageRef{
		{Ecosystem: "pypi", Name: "requests", Version: "2.32.0"},
	}))

	var n int
	require.NoError(t, db.Get(&n, `SELECT COUNT(*) FROM component_packages WHERE component_id = ?`, cid))
	assert.Equal(t, 1, n)
}

func TestStoreComponentsForPackages_ExactAndAnyVersion_ReturnsOwningComponents(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)
	ctx := context.Background()
	api := seedComponent(t, db, "api", true)
	worker := seedComponent(t, db, "worker", true)
	retired := seedComponent(t, db, "retired", false)

	requests231 := component.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"}
	requests232 := component.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.32.0"}
	require.NoError(t, replaceInventory(t, db, store, api, []component.PackageRef{requests231}))
	require.NoError(t, replaceInventory(t, db, store, worker, []component.PackageRef{requests231, requests232}))
	require.NoError(t, replaceInventory(t, db, store, retired, []component.PackageRef{requests231}))

	anyVersion := component.PackageRef{Ecosystem: "pypi", Name: "requests"}
	npmRequests := component.PackageRef{Ecosystem: "npm", Name: "requests", Version: "2.31.0"}
	got, err := store.ComponentsForPackages(ctx, []component.PackageRef{requests231, requests232, anyVersion, npmRequests}, nil)
	require.NoError(t, err)

	names := func(refs []component.ComponentRef) []string {
		out := []string{}
		for _, r := range refs {
			out = append(out, r.Name)
		}
		return out
	}
	assert.Equal(t, []string{"api", "worker"}, names(got[requests231]), "disabled components are excluded")
	assert.Equal(t, []string{"worker"}, names(got[requests232]))
	assert.Equal(t, []string{"api", "worker"}, names(got[anyVersion]), "empty version matches any version, deduplicated")
	assert.Empty(t, got[npmRequests], "ecosystem must match")
	assert.Equal(t, "default", got[requests231][0].ProjectLabel)
}

func TestStoreComponentsForPackages_EmptyInput_ReturnsEmptyMap(t *testing.T) {
	got, err := component.NewStore(newTestDB(t)).ComponentsForPackages(context.Background(), nil, nil)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestScanServiceRun_SBOMWithPackages_PersistsInventory(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	store := component.NewStore(db)
	ctx := context.Background()
	cid := seedComponent(t, db, "api", true)

	body := []byte(`{"bomFormat":"CycloneDX","components":[
		{"type":"library","name":"requests","version":"2.31.0","purl":"pkg:pypi/requests@2.31.0"}]}`)
	sum := sha256.Sum256(body)
	require.NoError(t, blobs.PutBlob(ctx, "sboms/api.json", body))
	res, err := db.Exec(`INSERT INTO scan_runs (component_id, trigger, status, sbom_blob_path, sbom_size_bytes, sbom_sha256)
	                     VALUES (?, 'upload', 'pending', 'sboms/api.json', ?, ?)`, cid, len(body), hex.EncodeToString(sum[:]))
	require.NoError(t, err)
	runID, err := res.LastInsertId()
	require.NoError(t, err)

	svc := component.NewScanService(component.ScanServiceConfig{}, component.ScanServiceDeps{DB: db, Store: store, Blob: blobs})
	require.NoError(t, svc.Run(ctx, runID))

	ref := component.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"}
	got, err := store.ComponentsForPackages(ctx, []component.PackageRef{ref}, nil)
	require.NoError(t, err)
	require.Len(t, got[ref], 1)
	assert.Equal(t, cid, got[ref][0].ID)
}

// seedProjectComponent inserts an enabled component under a fresh project and
// returns the project and component ids.
func seedProjectComponent(t *testing.T, db *config.GateDB, label, name string) (projectID, componentID int64) {
	t.Helper()
	res, err := db.Exec(`INSERT INTO projects (label, display_name, created_via, created_at, enabled)
	                     VALUES (?, ?, 'api', CURRENT_TIMESTAMP, 1)`, label, label)
	require.NoError(t, err)
	projectID, err = res.LastInsertId()
	require.NoError(t, err)
	res, err = db.Exec(`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (?, ?, 'pypi', 1)`, projectID, name)
	require.NoError(t, err)
	componentID, err = res.LastInsertId()
	require.NoError(t, err)
	return projectID, componentID
}

func TestStoreComponentsForPackages_ProjectFilter_ReturnsOnlyThoseProjects(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)
	ctx := context.Background()
	ref := component.PackageRef{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"}

	projA, compA := seedProjectComponent(t, db, "team-a", "api")
	projB, compB := seedProjectComponent(t, db, "team-b", "api")
	_, compC := seedProjectComponent(t, db, "team-c", "api")
	for _, cid := range []int64{compA, compB, compC} {
		require.NoError(t, replaceInventory(t, db, store, cid, []component.PackageRef{ref}))
	}

	ids := func(refs []component.ComponentRef) []int64 {
		out := []int64{}
		for _, r := range refs {
			out = append(out, r.ID)
		}
		return out
	}

	got, err := store.ComponentsForPackages(ctx, []component.PackageRef{ref}, []int64{projA})
	require.NoError(t, err)
	assert.Equal(t, []int64{compA}, ids(got[ref]), "only project A's component")

	got, err = store.ComponentsForPackages(ctx, []component.PackageRef{ref}, []int64{projA, projB})
	require.NoError(t, err)
	assert.Equal(t, []int64{compA, compB}, ids(got[ref]))

	got, err = store.ComponentsForPackages(ctx, []component.PackageRef{ref}, nil)
	require.NoError(t, err)
	assert.Equal(t, []int64{compA, compB, compC}, ids(got[ref]), "nil filter means every project")

	got, err = store.ComponentsForPackages(ctx, []component.PackageRef{ref}, []int64{})
	require.NoError(t, err)
	assert.Empty(t, got, "an empty, non-nil filter matches no project")
}

// replaceInventory publishes pkgs as the inventory of a fresh finished scan run
// of componentID, the way ScanService.Run does on success.
func replaceInventory(t *testing.T, db *config.GateDB, store *component.Store, componentID int64, pkgs []component.PackageRef) error {
	t.Helper()
	ctx := context.Background()
	runID := insertDoneRun(t, db, componentID)
	if err := store.SetLastScanID(ctx, componentID, runID); err != nil {
		return err
	}
	applied, err := store.ReplaceComponentPackages(ctx, componentID, runID, pkgs)
	if err == nil && !applied {
		t.Fatalf("inventory of run %d was not applied", runID)
	}
	return err
}

// Security review of #406: NuGet artifacts.version is lowercase now, so the
// PURL key must fold the NuGet version the same way (other ecosystems keep it).
func TestNormalizePackageRef_NuGetPrereleaseVersion_FoldsToArtifactVersion(t *testing.T) {
	ref, ok := component.PackageRefFromPURL("pkg:nuget/Foo.Lib@1.0.0-RC1")
	require.True(t, ok)
	assert.Equal(t, component.PackageRef{Ecosystem: "nuget", Name: "foo.lib", Version: "1.0.0-rc1"}, ref)
	assert.Equal(t, ref, component.NormalizePackageRef("nuget", "foo.lib", "1.0.0-rc1"))
	assert.Equal(t, "1.0.0-rc1", component.NormalizePackageRef("nuget__corp", "Corp.Lib", "1.0.0-RC1").Version)
	assert.Equal(t, "1.0.0-RC1", component.NormalizePackageRef("npm", "foo", "1.0.0-RC1").Version)
}
