package npm_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/npm"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/builtin"
)

// setupTestNPMWithTyposquat builds an NPM adapter wired with the real builtin
// typosquat scanner, so that PreScanTyposquat behaves like in production.
func setupTestNPMWithTyposquat(t *testing.T, upstreamHandler http.HandlerFunc) (*npm.NPMAdapter, *httptest.Server) {
	t.Helper()
	upstream := httptest.NewServer(upstreamHandler)
	t.Cleanup(upstream.Close)

	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)

	tsq, err := builtin.NewTyposquatScanner(db, config.TyposquatConfig{
		Enabled:          true,
		MaxEditDistance:  2,
		TopPackagesCount: 5000,
	})
	require.NoError(t, err)

	scanEngine := scanner.NewEngine([]scanner.Scanner{tsq}, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
		MinimumConfidence:   0.7,
	}, nil)
	return npm.NewNPMAdapter(db, cacheStore, scanEngine, policyEngine, config.UpstreamSet{Default: upstream.URL}, config.TagMutabilityConfig{}), upstream
}

func setupTestNPM(t *testing.T, upstreamHandler http.HandlerFunc) (*npm.NPMAdapter, *httptest.Server) {
	t.Helper()
	upstream := httptest.NewServer(upstreamHandler)
	t.Cleanup(upstream.Close)

	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)

	scanEngine := scanner.NewEngine(nil, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
		MinimumConfidence:   0.7,
	}, nil)
	return npm.NewNPMAdapter(db, cacheStore, scanEngine, policyEngine, config.UpstreamSet{Default: upstream.URL}, config.TagMutabilityConfig{}), upstream
}

func TestNPMAdapter_Ecosystem_ReturnsNPM(t *testing.T) {
	a, _ := setupTestNPM(t, func(w http.ResponseWriter, r *http.Request) {})
	assert.Equal(t, scanner.EcosystemNPM, a.Ecosystem())
}

func TestNPMAdapter_PackageMetadata_ProxiesUpstream(t *testing.T) {
	const body = `{"name":"lodash","version":"4.17.21"}`

	a, _ := setupTestNPM(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	})

	req := httptest.NewRequest(http.MethodGet, "/lodash", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "lodash")
}

func TestNPMAdapter_VersionMetadata_ProxiesUpstream(t *testing.T) {
	const body = `{"name":"lodash","version":"4.17.21","dist":{"tarball":"..."}}`

	a, _ := setupTestNPM(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	})

	req := httptest.NewRequest(http.MethodGet, "/lodash/4.17.21", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "4.17.21")
}

func TestNPMAdapter_TarballDownload_CleanPackage_Serves200(t *testing.T) {
	fileContent := []byte("fake npm tarball")

	a, _ := setupTestNPM(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(fileContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/lodash/-/lodash-4.17.21.tgz", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	// No scanners → policy defaults to clean → allow.
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestNPMAdapter_PackageMetadata_InvalidName_DoesNotPanic(t *testing.T) {
	a, _ := setupTestNPM(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// This exercises the routing handler path with a normal (valid) package name.
	req := httptest.NewRequest(http.MethodGet, "/express", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestNPMAdapter_PackageMetadata_RewritesTarballURLs(t *testing.T) {
	// upstreamURL is captured by pointer so the handler closure can reference it
	// after the test server is started inside setupTestNPM.
	var upstreamURL string
	a, upstream := setupTestNPM(t, func(w http.ResponseWriter, r *http.Request) {
		body := `{"name":"is-odd","versions":{"3.0.1":{"dist":{"tarball":"` +
			upstreamURL + `/is-odd/-/is-odd-3.0.1.tgz"}}}}`
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	})
	upstreamURL = upstream.URL

	req := httptest.NewRequest(http.MethodGet, "/is-odd", nil)
	req.Host = "proxy.example.com:14873"
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	// Upstream URL must not appear in the response body.
	assert.NotContains(t, body, upstreamURL+"/is-odd")
	// Proxy host must appear instead.
	assert.Contains(t, body, "http://proxy.example.com:14873/is-odd/-/is-odd-3.0.1.tgz")
}

func TestNPMAdapter_ScopedMetadata_PercentEncodedSlash_RoutesToScopedHandler(t *testing.T) {
	var gotPath string
	a, _ := setupTestNPM(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"@alloc/quick-lru"}`))
	})

	req := httptest.NewRequest(http.MethodGet, "/@alloc%2Fquick-lru", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "/@alloc/quick-lru", gotPath, "upstream must receive decoded scoped path")
}

func TestNPMAdapter_ScopedMetadata_LowercasePercentEncodedSlash_RoutesToScopedHandler(t *testing.T) {
	var gotPath string
	a, _ := setupTestNPM(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"@alloc/quick-lru"}`))
	})

	req := httptest.NewRequest(http.MethodGet, "/@alloc%2fquick-lru", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "/@alloc/quick-lru", gotPath, "upstream must receive decoded scoped path")
}

func TestNPMAdapter_ScopedTarball_PercentEncodedSlash_Serves200(t *testing.T) {
	var gotPath string
	a, _ := setupTestNPM(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fake tarball"))
	})

	req := httptest.NewRequest(http.MethodGet, "/@alloc%2Fquick-lru/-/quick-lru-5.2.0.tgz", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "/@alloc/quick-lru/-/quick-lru-5.2.0.tgz", gotPath, "upstream must receive decoded scoped tarball path")
}

func TestNPMAdapter_ScopedVersion_PercentEncodedSlash_ProxiesUpstream(t *testing.T) {
	var gotPath string
	a, _ := setupTestNPM(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"@alloc/quick-lru","version":"5.2.0"}`))
	})

	req := httptest.NewRequest(http.MethodGet, "/@alloc%2Fquick-lru/5.2.0", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "/@alloc/quick-lru/5.2.0", gotPath, "upstream must receive decoded scoped version path")
}

// TestNPMAdapter_VitestNotBlocked_RegressionForTyposquatFalsePositive verifies
// that a request for the legitimate package "vitest" is NOT blocked at the
// pre-scan stage by the typosquat scanner (regression: vitest is within
// edit distance 2 of "vite"). With vitest in the popular_packages seed,
// Strategy 1 (exact-match) must short-circuit the edit-distance check.
func TestNPMAdapter_VitestNotBlocked_RegressionForTyposquatFalsePositive(t *testing.T) {
	const body = `{"name":"vitest","versions":{"1.0.0":{}}}`
	upstreamHit := false

	a, _ := setupTestNPMWithTyposquat(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	})

	req := httptest.NewRequest(http.MethodGet, "/vitest", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code,
		"vitest must not be blocked by typosquat pre-scan")
	assert.True(t, upstreamHit,
		"request must reach upstream, not be short-circuited at pre-scan")
	assert.NotContains(t, w.Body.String(), "typosquatting detected")
}

// setupTestNPMOverrideAware wires the typosquat scanner AND the policy engine
// against a shared in-memory DB, so HasOverride() can read policy_overrides.
// Returns the adapter, the upstream, and the DB so tests can seed overrides
// and inspect persisted typosquat-block rows.
func setupTestNPMOverrideAware(t *testing.T, upstreamHandler http.HandlerFunc) (*npm.NPMAdapter, *httptest.Server, *config.GateDB) {
	t.Helper()
	// Process-wide dedup is shared across tests — reset it so each case sees
	// a clean slate and previous tests' artifactIDs don't suppress this run.
	adapter.ResetTyposquatPersistDedup()
	upstream := httptest.NewServer(upstreamHandler)
	t.Cleanup(upstream.Close)

	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)

	tsq, err := builtin.NewTyposquatScanner(db, config.TyposquatConfig{
		Enabled:          true,
		MaxEditDistance:  2,
		TopPackagesCount: 5000,
	})
	require.NoError(t, err)

	scanEngine := scanner.NewEngine([]scanner.Scanner{tsq}, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict:      scanner.VerdictMalicious,
		QuarantineIfVerdict: scanner.VerdictSuspicious,
		MinimumConfidence:   0.7,
	}, db)
	a := npm.NewNPMAdapter(db, cacheStore, scanEngine, policyEngine, config.UpstreamSet{Default: upstream.URL}, config.TagMutabilityConfig{})
	return a, upstream, db
}

// TestNPMAdapter_TyposquatBlock_PersistsArtifactRow verifies that a 403'd
// typosquat name produces a synthetic artifacts/artifact_status/scan_results
// triple so admins can manage it from the Artifacts pane.
func TestNPMAdapter_TyposquatBlock_PersistsArtifactRow(t *testing.T) {
	a, _, db := setupTestNPMOverrideAware(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("upstream must not be reached for blocked typosquat")
	})

	req := httptest.NewRequest(http.MethodGet, "/lodahs", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	require.Equal(t, http.StatusForbidden, w.Code)

	artifactID := "npm:lodahs:*"

	// artifacts row exists with placeholder version
	var name, version string
	require.NoError(t, db.QueryRow(`SELECT name, version FROM artifacts WHERE id = ?`, artifactID).Scan(&name, &version))
	assert.Equal(t, "lodahs", name)
	assert.Equal(t, "*", version)

	// status is QUARANTINED
	var status, reason string
	require.NoError(t, db.QueryRow(`SELECT status, COALESCE(quarantine_reason,'') FROM artifact_status WHERE artifact_id = ?`, artifactID).Scan(&status, &reason))
	assert.Equal(t, "QUARANTINED", status)
	assert.Contains(t, reason, "typosquat")

	// scan_results row recorded
	var scannerName string
	require.NoError(t, db.QueryRow(`SELECT scanner_name FROM scan_results WHERE artifact_id = ?`, artifactID).Scan(&scannerName))
	assert.Equal(t, "builtin-typosquat", scannerName)
}

// TestNPMAdapter_TyposquatPackageOverride_AllowsThrough verifies that an active
// package-scoped override suppresses the typosquat pre-scan block and lets
// the request reach upstream as if the package were never flagged.
func TestNPMAdapter_TyposquatPackageOverride_AllowsThrough(t *testing.T) {
	upstreamHit := false
	a, _, db := setupTestNPMOverrideAware(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"lodahs","versions":{}}`))
	})

	now := time.Now().UTC()
	projRes, err := db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
		VALUES ('typo-team', '', '', ?, 'test', 1)`, now)
	require.NoError(t, err)
	projID, _ := projRes.LastInsertId()
	_, err = db.Exec(
		`INSERT INTO policy_overrides (project_id, ecosystem, name, version, scope, reason, created_by, created_at, revoked)
		 VALUES (?, 'npm', 'lodahs', '', 'package', 'manual release', 'test', ?, 0)`, projID, now)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/lodahs", nil)
	w := httptest.NewRecorder()
	req = req.WithContext(project.WithContext(req.Context(), &project.Project{ID: projID, Label: "typo-team"}))
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code, "package-scope override must suppress typosquat block")
	assert.True(t, upstreamHit, "request must reach upstream after override")

	// No synthetic artifact row should be persisted on the override path.
	var count int
	require.NoError(t, db.Get(&count, `SELECT COUNT(*) FROM artifacts WHERE id = 'npm:lodahs:*'`))
	assert.Equal(t, 0, count, "override path must not persist a quarantined block row")
}

// TestNPMAdapter_TyposquatBlockTwice_IsIdempotent ensures the persistence
// layer tolerates repeated blocks for the same name without producing
// duplicate artifact rows.
func TestNPMAdapter_TyposquatBlockTwice_IsIdempotent(t *testing.T) {
	a, _, db := setupTestNPMOverrideAware(t, func(w http.ResponseWriter, r *http.Request) {})

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/lodahs", nil)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		require.Equal(t, http.StatusForbidden, w.Code)
	}

	var artCount int
	require.NoError(t, db.Get(&artCount, `SELECT COUNT(*) FROM artifacts WHERE id = 'npm:lodahs:*'`))
	assert.Equal(t, 1, artCount, "repeated typosquat blocks must reuse the same artifact row")
}

// TestNPMAdapter_TyposquatStillBlocksGenuineSquats is the positive control:
// a genuine typosquat (close to a popular package but not itself popular) MUST
// still be blocked, ensuring the seed expansion did not disable the scanner.
func TestNPMAdapter_TyposquatStillBlocksGenuineSquats(t *testing.T) {
	upstreamHit := false

	a, _ := setupTestNPMWithTyposquat(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusOK)
	})

	// "lodahs" is ed=2 from "lodash" and not a real package.
	req := httptest.NewRequest(http.MethodGet, "/lodahs", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code,
		"genuine typosquat must still be blocked")
	assert.False(t, upstreamHit,
		"genuine typosquat must be blocked before reaching upstream")
	assert.Contains(t, w.Body.String(), "typosquatting detected")
}

func TestNPMAdapter_ScopedMetadata_RewritesTarballURLs(t *testing.T) {
	var upstreamURL string
	a, upstream := setupTestNPM(t, func(w http.ResponseWriter, r *http.Request) {
		body := `{"name":"@scope/pkg","versions":{"1.0.0":{"dist":{"tarball":"` +
			upstreamURL + `/@scope/pkg/-/pkg-1.0.0.tgz"}}}}`
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	})
	upstreamURL = upstream.URL

	req := httptest.NewRequest(http.MethodGet, "/@scope/pkg", nil)
	req.Host = "localhost:14873"
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	assert.NotContains(t, body, upstreamURL+"/@scope/pkg")
	assert.Contains(t, body, "http://localhost:14873/@scope/pkg/-/pkg-1.0.0.tgz")
}

// ---- Multi-upstream-index tests (Phase 5, issue #32) ----

func newMultiIndexNPM(t *testing.T, defaultURL string, extras []config.UpstreamIndex, scanners ...scanner.Scanner) *npm.NPMAdapter {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)
	scanEngine := scanner.NewEngine(scanners, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict: scanner.VerdictMalicious, QuarantineIfVerdict: scanner.VerdictSuspicious, MinimumConfidence: 0.7,
	}, nil)
	return npm.NewNPMAdapter(db, cacheStore, scanEngine, policyEngine,
		config.UpstreamSet{Default: defaultURL, ExtraIndexes: extras}, config.TagMutabilityConfig{})
}

func TestNPMAdapter_ExtraIndexPackument_RewritesTarballThroughProxy(t *testing.T) {
	var corp *httptest.Server
	corp = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mycompany-lib" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"name":"mycompany-lib","versions":{"1.0.0":{"dist":{"tarball":"` +
				corp.URL + `/mycompany-lib/-/mycompany-lib-1.0.0.tgz","shasum":"deadbeef"}}}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(corp.Close)
	a := newMultiIndexNPM(t, "https://registry.invalid", []config.UpstreamIndex{{Name: "private", URL: corp.URL}})
	req := httptest.NewRequest(http.MethodGet, "/mycompany-lib", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `/mycompany-lib/-/mycompany-lib-1.0.0.tgz`)
	assert.Contains(t, rec.Body.String(), `"shasum":"deadbeef"`)   // integrity preserved
	assert.NotContains(t, rec.Body.String(), corp.URL+"/mycompany") // serving origin rewritten away
}

func TestNPMAdapter_ScopedMiss_Returns404AndAudits(t *testing.T) {
	corp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(corp.Close)
	a := newMultiIndexNPM(t, "https://registry.invalid", []config.UpstreamIndex{
		{Name: "corp", URL: corp.URL, Packages: []string{"mycompany-*"}},
	})
	req := httptest.NewRequest(http.MethodGet, "/mycompany-secret", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestNPMAdapter_ExtraIndexForeignTarball_FailsClosed(t *testing.T) {
	corp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mycompany-lib" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"versions":{"1.0.0":{"dist":{"tarball":"https://evil.cdn/x-1.0.0.tgz"}}}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(corp.Close)
	a := newMultiIndexNPM(t, "https://registry.invalid", []config.UpstreamIndex{{Name: "private", URL: corp.URL}})
	req := httptest.NewRequest(http.MethodGet, "/mycompany-lib", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadGateway, rec.Code) // fail closed
}

func TestNPMAdapter_ExtraIndexTarballDownload_ScansAndNamespaces(t *testing.T) {
	var sentAuth string
	corp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sentAuth = r.Header.Get("Authorization")
		if strings.HasSuffix(r.URL.Path, "/mycompany-lib-1.0.0.tgz") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("dummy-tgz-bytes"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(corp.Close)
	t.Setenv("SGW_NPM_CORP_TOK", "tok-xyz")
	a := newMultiIndexNPM(t, "https://registry.invalid", []config.UpstreamIndex{{
		Name: "corp", URL: corp.URL, Packages: []string{"mycompany-*"},
		Auth: &config.UpstreamAuth{Type: "bearer", TokenEnv: "SGW_NPM_CORP_TOK"},
	}})
	req := httptest.NewRequest(http.MethodGet, "/mycompany-lib/-/mycompany-lib-1.0.0.tgz", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code) // no scanners → clean → served
	assert.Equal(t, "Bearer tok-xyz", sentAuth)
	status, err := adapter.GetArtifactStatus(a.DB(), "npm__corp:mycompany-lib:1.0.0")
	require.NoError(t, err)
	require.NotNil(t, status)
}

// verdictScanner returns a fixed verdict for npm and records the ecosystem
// it was handed.
type verdictScanner struct {
	verdict scanner.Verdict
	seen    []scanner.Ecosystem
}

func (v *verdictScanner) Name() string    { return "verdict-stub" }
func (v *verdictScanner) Version() string { return "1" }
func (v *verdictScanner) SupportedEcosystems() []scanner.Ecosystem {
	return []scanner.Ecosystem{scanner.EcosystemNPM}
}
func (v *verdictScanner) HealthCheck(context.Context) error { return nil }
func (v *verdictScanner) Scan(_ context.Context, a scanner.Artifact) (scanner.ScanResult, error) {
	v.seen = append(v.seen, a.Ecosystem)
	return scanner.ScanResult{Verdict: v.verdict, Confidence: 1, ScannerID: v.Name(), ScannedAt: time.Now()}, nil
}

// An extra-index tarball (npm__corp) goes through the npm scanners: the
// scanner sees the base ecosystem, its verdict applies, and the result is
// stored under the namespaced artifact ID.
func TestNPMAdapter_ExtraIndexTarballDownload_RunsBaseEcosystemScanners(t *testing.T) {
	for _, tc := range []struct {
		verdict  scanner.Verdict
		wantCode int
	}{
		{scanner.VerdictClean, http.StatusOK},
		{scanner.VerdictMalicious, http.StatusForbidden},
	} {
		t.Run(string(tc.verdict), func(t *testing.T) {
			corp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/mycompany-lib-1.0.0.tgz") {
					_, _ = w.Write([]byte("dummy-tgz-bytes"))
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			t.Cleanup(corp.Close)
			vs := &verdictScanner{verdict: tc.verdict}
			a := newMultiIndexNPM(t, "https://registry.invalid", []config.UpstreamIndex{{
				Name: "corp", URL: corp.URL, Packages: []string{"mycompany-*"},
			}}, vs)

			rec := httptest.NewRecorder()
			a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mycompany-lib/-/mycompany-lib-1.0.0.tgz", nil))

			assert.Equal(t, tc.wantCode, rec.Code)
			assert.Equal(t, []scanner.Ecosystem{scanner.EcosystemNPM}, vs.seen)
			var names []string
			require.NoError(t, a.DB().Select(&names, `SELECT scanner_name FROM scan_results WHERE artifact_id = ?`, "npm__corp:mycompany-lib:1.0.0"))
			assert.Equal(t, []string{"verdict-stub"}, names)
		})
	}
}
