package versiondiff

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

func seedIndexArtifact(t *testing.T, db *config.GateDB, id, eco, name, version string, age time.Duration) {
	t.Helper()
	ts := time.Now().UTC().Add(-age)
	_, err := db.Exec(
		`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		 VALUES (?, ?, ?, ?, '', 'sha-' || ?, 100, ?, ?, '')`,
		id, eco, name, version, id, ts, ts)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO artifact_status (artifact_id, status) VALUES (?, 'CLEAN')`, id)
	require.NoError(t, err)
}

// The engine hands version-diff the base ecosystem (Ecosystem) plus the
// namespaced one (SourceEcosystem). The baseline must come from the same
// upstream index only: a public version is never the baseline of a private
// package, and a private version never the baseline of a public one.
func TestLookupPrevious_NamespacedArtifact_UsesSameIndexOnly(t *testing.T) {
	db := newTestDB(t)
	s := &VersionDiffScanner{db: db}
	ctx := context.Background()

	seedIndexArtifact(t, db, "npm:pkg:1.0.0", "npm", "pkg", "1.0.0", 3*time.Hour)
	seedIndexArtifact(t, db, "npm__private:pkg:2.0.0", "npm__private", "pkg", "2.0.0", 0)

	private := scanner.Artifact{
		ID: "npm__private:pkg:2.0.0", Ecosystem: scanner.EcosystemNPM, SourceEcosystem: "npm__private",
		Name: "pkg", Version: "2.0.0",
	}
	_, err := s.lookupPrevious(ctx, private)
	require.ErrorIs(t, err, sql.ErrNoRows, "a public version must not be the baseline of a private package")

	seedIndexArtifact(t, db, "npm__private:pkg:1.5.0", "npm__private", "pkg", "1.5.0", time.Hour)
	cands, err := s.lookupPrevious(ctx, private)
	require.NoError(t, err)
	require.Len(t, cands, 1)
	assert.Equal(t, "npm__private:pkg:1.5.0", cands[0].id)

	public := scanner.Artifact{ID: "npm:pkg:3.0.0", Ecosystem: scanner.EcosystemNPM, Name: "pkg", Version: "3.0.0"}
	seedIndexArtifact(t, db, "npm:pkg:3.0.0", "npm", "pkg", "3.0.0", 0)
	cands, err = s.lookupPrevious(ctx, public)
	require.NoError(t, err)
	require.Len(t, cands, 1)
	assert.Equal(t, "npm:pkg:1.0.0", cands[0].id, "a private version must not be the baseline of a public package")
}

func TestLookupPrevious_NamespacedMaven_UsesSameIndexOnly(t *testing.T) {
	db := newTestDB(t)
	s := &VersionDiffScanner{db: db}
	ctx := context.Background()

	seedIndexArtifact(t, db, "maven:g:a:1.0:a-1.0.jar", "maven", "g:a", "1.0", 2*time.Hour)
	seedIndexArtifact(t, db, "maven__corp:g:a:2.0:a-2.0.jar", "maven__corp", "g:a", "2.0", 0)

	art := scanner.Artifact{
		ID: "maven__corp:g:a:2.0:a-2.0.jar", Ecosystem: scanner.EcosystemMaven, SourceEcosystem: "maven__corp",
		Name: "g:a", Version: "2.0",
	}
	_, err := s.lookupPrevious(ctx, art)
	require.ErrorIs(t, err, sql.ErrNoRows)

	seedIndexArtifact(t, db, "maven__corp:g:a:1.5:a-1.5.jar", "maven__corp", "g:a", "1.5", time.Hour)
	cands, err := s.lookupPrevious(ctx, art)
	require.NoError(t, err)
	require.Len(t, cands, 1)
	assert.Equal(t, "maven__corp:g:a:1.5:a-1.5.jar", cands[0].id)
}
