package component_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// insertDoneRun inserts a finished scan run for componentID and returns its id.
func insertDoneRun(t *testing.T, db *config.GateDB, componentID int64) int64 {
	t.Helper()
	var id int64
	require.NoError(t, db.QueryRowx(`INSERT INTO scan_runs (component_id, trigger, status, sbom_blob_path, sbom_size_bytes, sbom_sha256)
	                     VALUES (?, 'upload', 'done', 'sboms/x.json', 1, 'abc') RETURNING id`, componentID).Scan(&id))
	return id
}

// insertComponent inserts an enabled component under the default project with
// a unique name. RETURNING id keeps it usable on PostgreSQL.
func insertComponent(t *testing.T, db *config.GateDB) int64 {
	t.Helper()
	var id int64
	require.NoError(t, db.QueryRowx(`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (1, ?, 'pypi', TRUE) RETURNING id`,
		fmt.Sprintf("order-%d", time.Now().UnixNano())).Scan(&id))
	return id
}

func inventory(t *testing.T, db *config.GateDB, componentID int64) []string {
	t.Helper()
	var rows []string
	require.NoError(t, db.Select(&rows,
		`SELECT ecosystem || '/' || name || '@' || version FROM component_packages WHERE component_id = ?`, componentID))
	sort.Strings(rows)
	return rows
}

func lastScanID(t *testing.T, db *config.GateDB, componentID int64) int64 {
	t.Helper()
	var id int64
	require.NoError(t, db.Get(&id, `SELECT last_scan_id FROM components WHERE id = ?`, componentID))
	return id
}

func pkg(name, version string) component.PackageRef {
	return component.PackageRef{Ecosystem: "pypi", Name: name, Version: version}
}

func TestStoreSetLastScanID_OlderRun_KeepsNewerPointer(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)
	ctx := context.Background()
	cid := seedComponent(t, db, "api", true)
	older := insertDoneRun(t, db, cid)
	newer := insertDoneRun(t, db, cid)

	require.NoError(t, store.SetLastScanID(ctx, cid, newer))
	require.NoError(t, store.SetLastScanID(ctx, cid, older))
	assert.Equal(t, newer, lastScanID(t, db, cid), "an older run finishing later must not repoint last_scan_id")
}

func TestStoreReplaceComponentPackages_OlderRunFinishesLater_KeepsNewerInventory(t *testing.T) {
	olderRunFinishesLater(t, newTestDB(t))
}

func olderRunFinishesLater(t *testing.T, db *config.GateDB) {
	store := component.NewStore(db)
	ctx := context.Background()
	cid := insertComponent(t, db)
	older := insertDoneRun(t, db, cid)
	newer := insertDoneRun(t, db, cid)

	// The newer run completes first ...
	require.NoError(t, store.SetLastScanID(ctx, cid, newer))
	applied, err := store.ReplaceComponentPackages(ctx, cid, newer, []component.PackageRef{pkg("requests", "2.32.0")})
	require.NoError(t, err)
	assert.True(t, applied)

	// ... then the older one.
	require.NoError(t, store.SetLastScanID(ctx, cid, older))
	applied, err = store.ReplaceComponentPackages(ctx, cid, older, []component.PackageRef{pkg("requests", "2.31.0"), pkg("flask", "3.0.0")})
	require.NoError(t, err)
	assert.False(t, applied, "a superseded run must not write the inventory")

	assert.Equal(t, []string{"pypi/requests@2.32.0"}, inventory(t, db, cid))
}

func TestStoreReplaceComponentPackages_SupersededMidWrite_StopsAndNewerRunWins(t *testing.T) {
	supersededMidWrite(t, newTestDB(t))
}

func supersededMidWrite(t *testing.T, db *config.GateDB) {
	store := component.NewStore(db)
	ctx := context.Background()
	cid := insertComponent(t, db)
	older := insertDoneRun(t, db, cid)
	newer := insertDoneRun(t, db, cid)

	// The newer run takes over after the older run's first chunk committed.
	chunks := 0
	component.SetInventoryChunkForTest(store, 1, func() {
		chunks++
		if chunks == 1 {
			require.NoError(t, store.SetLastScanID(ctx, cid, newer))
		}
	})
	require.NoError(t, store.SetLastScanID(ctx, cid, older))
	applied, err := store.ReplaceComponentPackages(ctx, cid, older,
		[]component.PackageRef{pkg("a", "1"), pkg("b", "1"), pkg("c", "1")})
	require.NoError(t, err)
	assert.False(t, applied)
	assert.Equal(t, 1, chunks, "no chunk may commit once the run is superseded")

	component.SetInventoryChunkForTest(store, 1, nil)
	applied, err = store.ReplaceComponentPackages(ctx, cid, newer, []component.PackageRef{pkg("b", "1"), pkg("z", "9")})
	require.NoError(t, err)
	assert.True(t, applied)
	assert.Equal(t, []string{"pypi/b@1", "pypi/z@9"}, inventory(t, db, cid))
}

func TestStoreReplaceComponentPackages_Unchanged_WritesNothing(t *testing.T) {
	db := newTestDB(t)
	store := component.NewStore(db)
	ctx := context.Background()
	cid := seedComponent(t, db, "api", true)
	run1 := insertDoneRun(t, db, cid)
	run2 := insertDoneRun(t, db, cid)
	pkgs := []component.PackageRef{pkg("requests", "2.32.0"), pkg("flask", "3.0.0")}

	require.NoError(t, store.SetLastScanID(ctx, cid, run1))
	_, err := store.ReplaceComponentPackages(ctx, cid, run1, pkgs)
	require.NoError(t, err)

	chunks := 0
	component.SetInventoryChunkForTest(store, 500, func() { chunks++ })
	require.NoError(t, store.SetLastScanID(ctx, cid, run2))
	applied, err := store.ReplaceComponentPackages(ctx, cid, run2, pkgs)
	require.NoError(t, err)
	assert.True(t, applied)
	assert.Zero(t, chunks, "an unchanged inventory opens no write transaction")
	assert.Equal(t, []string{"pypi/flask@3.0.0", "pypi/requests@2.32.0"}, inventory(t, db, cid))
}

// A large SBOM must not hold the SQLite writer lock for the whole inventory:
// the write is split into short transactions and other writers get in between.
func TestStoreReplaceComponentPackages_LargeInventory_BoundedTransactions(t *testing.T) {
	db, err := config.InitDB(config.DatabaseConfig{Backend: "sqlite",
		SQLite: config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "gate.db")}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	store := component.NewStore(db)
	ctx := context.Background()
	cid := seedComponent(t, db, "monolith", true)
	run := insertDoneRun(t, db, cid)
	require.NoError(t, store.SetLastScanID(ctx, cid, run))

	const total, chunk = 1000, 100
	pkgs := make([]component.PackageRef, total)
	for i := range pkgs {
		pkgs[i] = pkg(fmt.Sprintf("pkg-%04d", i), "1.0.0")
	}

	chunks := 0
	component.SetInventoryChunkForTest(store, chunk, func() {
		chunks++
		// A concurrent proxy-style write gets the writer lock between chunks.
		wctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		_, werr := db.ExecContext(wctx,
			`UPDATE projects SET display_name = ? WHERE id = 1`, fmt.Sprintf("probe-%d", chunks))
		require.NoError(t, werr)
	})
	applied, err := store.ReplaceComponentPackages(ctx, cid, run, pkgs)
	require.NoError(t, err)
	assert.True(t, applied)
	assert.Equal(t, total/chunk, chunks)
	assert.Len(t, inventory(t, db, cid), total)
}

func TestScanServiceRun_OlderRunFinishesLast_KeepsNewerInventory(t *testing.T) {
	db := newTestDB(t)
	blobs := newMemBlobStore()
	store := component.NewStore(db)
	ctx := context.Background()
	cid := seedComponent(t, db, "api", true)

	pendingRun := func(path, purl string) int64 {
		body := []byte(`{"bomFormat":"CycloneDX","components":[{"type":"library","name":"x","version":"1","purl":"` + purl + `"}]}`)
		sum := sha256.Sum256(body)
		require.NoError(t, blobs.PutBlob(ctx, path, body))
		res, err := db.Exec(`INSERT INTO scan_runs (component_id, trigger, status, sbom_blob_path, sbom_size_bytes, sbom_sha256)
		                     VALUES (?, 'upload', 'pending', ?, ?, ?)`, cid, path, len(body), hex.EncodeToString(sum[:]))
		require.NoError(t, err)
		id, err := res.LastInsertId()
		require.NoError(t, err)
		return id
	}
	older := pendingRun("sboms/old.json", "pkg:pypi/requests@2.31.0")
	newer := pendingRun("sboms/new.json", "pkg:pypi/requests@2.32.0")

	svc := component.NewScanService(component.ScanServiceConfig{}, component.ScanServiceDeps{DB: db, Store: store, Blob: blobs})
	require.NoError(t, svc.Run(ctx, newer))
	require.NoError(t, svc.Run(ctx, older))

	assert.Equal(t, newer, lastScanID(t, db, cid))
	assert.Equal(t, []string{"pypi/requests@2.32.0"}, inventory(t, db, cid))
}

// The ordering guard relies on the component row lock; run the scenarios on a
// real PostgreSQL when SGW_TEST_POSTGRES_DSN points at a scratch database.
func TestStoreReplaceComponentPackages_Postgres_OrderingGuard(t *testing.T) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	db, err := config.InitDB(config.DatabaseConfig{Backend: "postgres", Postgres: config.PostgresConfig{DSN: dsn}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	t.Run("older run finishes later", func(t *testing.T) { olderRunFinishesLater(t, db) })
	t.Run("superseded mid-write", func(t *testing.T) { supersededMidWrite(t, db) })
}
