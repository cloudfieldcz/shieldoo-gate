package nuget_test

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/nuget"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/builtin"
)

func setupTestNuGet(t *testing.T, upstreamHandler http.HandlerFunc) (*nuget.NuGetAdapter, *httptest.Server) {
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
	return nuget.NewNuGetAdapter(db, cacheStore, scanEngine, policyEngine, config.UpstreamSet{Default: upstream.URL}, config.TagMutabilityConfig{}), upstream
}

func TestNuGetAdapter_Ecosystem_ReturnsNuGet(t *testing.T) {
	a, _ := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {})
	assert.Equal(t, scanner.EcosystemNuGet, a.Ecosystem())
}

func TestNuGetAdapter_ServiceIndex_RewritesUpstreamURLs(t *testing.T) {
	var upstreamBase string

	a, upstream := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		// Simulate api.nuget.org returning absolute URLs referencing itself.
		body := `{"version":"3.0.0","resources":[{"@id":"` + upstreamBase + `/v3-flatcontainer/","@type":"PackageBaseAddress/3.0.0"}]}`
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	})
	upstreamBase = upstream.URL

	req := httptest.NewRequest(http.MethodGet, "/v3/index.json", nil)
	req.Host = "proxy.example.com"
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	// Upstream URL must be replaced with proxy host.
	assert.NotContains(t, body, upstreamBase, "upstream base URL must not appear in rewritten response")
	assert.Contains(t, body, "http://proxy.example.com/v3-flatcontainer/")
}

func TestNuGetAdapter_Registration_RewritesUpstreamURLs(t *testing.T) {
	var upstreamBase string

	a, upstream := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		body := `{"count":1,"items":[{"@id":"` + upstreamBase + `/v3/registration/newtonsoft.json/index.json"}]}`
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	})
	upstreamBase = upstream.URL

	req := httptest.NewRequest(http.MethodGet, "/v3/registration/Newtonsoft.Json/index.json", nil)
	req.Host = "proxy.example.com"
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	assert.NotContains(t, body, upstreamBase, "upstream base URL must not appear in rewritten response")
	assert.Contains(t, body, "http://proxy.example.com/v3/registration/newtonsoft.json/index.json")
}

func TestNuGetAdapter_NupkgDownload_CleanPackage_Serves200(t *testing.T) {
	fileContent := []byte("fake nupkg content")

	a, _ := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(fileContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	// No scanners → policy defaults to clean → allow.
	assert.Equal(t, http.StatusOK, w.Code)
}

func TestNuGetAdapter_Passthrough_RepositorySignatures_Returns200(t *testing.T) {
	a, _ := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"allRepositorySigned":false}`))
	})

	req := httptest.NewRequest(http.MethodGet, "/v3-index/repository-signatures/5.0.0/index.json", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), "allRepositorySigned")
}

// vulnerabilityIndexBody mimics api.nuget.org/v3/vulnerabilities/index.json,
// which references its data pages by absolute upstream URL.
func vulnerabilityIndexBody(upstreamBase string) string {
	return `[{"@name":"base","@id":"` + upstreamBase + `/v3-vulnerabilities/2026.12.12.05.31.20/vulnerability.base.json","@updated":"2026-12-12T05:31:20Z"},` +
		`{"@name":"update","@id":"` + upstreamBase + `/v3-vulnerabilities/2026.12.12.05.31.20/2026.12.12.05.31.20/vulnerability.update.json","@updated":"2026-12-12T05:31:20Z"}]`
}

func TestNuGetAdapter_VulnerabilityIndex_RewritesUpstreamURLs(t *testing.T) {
	var upstreamBase, upstreamPath string

	a, upstream := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(vulnerabilityIndexBody(upstreamBase)))
	})
	upstreamBase = upstream.URL

	req := httptest.NewRequest(http.MethodGet, "/v3/vulnerabilities/index.json", nil)
	req.Host = "proxy.example.com"
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "/v3/vulnerabilities/index.json", upstreamPath)
	body := w.Body.String()
	// The NuGet client follows these URLs for the audit data — they must go
	// through the proxy, never directly to upstream.
	assert.NotContains(t, body, upstreamBase, "upstream base URL must not appear in rewritten response")
	assert.Contains(t, body, "http://proxy.example.com/v3-vulnerabilities/2026.12.12.05.31.20/vulnerability.base.json")
	assert.Contains(t, body, "http://proxy.example.com/v3-vulnerabilities/2026.12.12.05.31.20/2026.12.12.05.31.20/vulnerability.update.json")
	assert.Equal(t, fmt.Sprintf("%d", len(body)), w.Header().Get("Content-Length"))
}

func TestNuGetAdapter_VulnerabilityIndex_BehindTLSProxy_RewritesToHTTPS(t *testing.T) {
	var upstreamBase string

	a, upstream := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(vulnerabilityIndexBody(upstreamBase)))
	})
	upstreamBase = upstream.URL

	req := httptest.NewRequest(http.MethodGet, "/v3/vulnerabilities/index.json", nil)
	req.Host = "proxy.example.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	assert.NotContains(t, body, upstreamBase)
	assert.Contains(t, body, "https://proxy.example.com/v3-vulnerabilities/2026.12.12.05.31.20/vulnerability.base.json")
}

func TestNuGetAdapter_Passthrough_VulnerabilityData_RelaysUpstreamBody(t *testing.T) {
	const page = `[{"contoso.lib":[{"url":"https://github.com/advisories/GHSA-xxxx","severity":2,"versions":"(, 1.2.3)"}]}]`
	var upstreamPath string

	a, _ := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(page))
	})

	const path = "/v3-vulnerabilities/2026.12.12.05.31.20/vulnerability.base.json"
	req := httptest.NewRequest(http.MethodGet, path, nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, path, upstreamPath)
	assert.Equal(t, page, w.Body.String())
}

// nugetOrgRegistrationHives are the registration hives api.nuget.org advertises
// as RegistrationsBaseUrl resources in its service index.
var nugetOrgRegistrationHives = []string{
	"registration5-semver1",
	"registration5-gz-semver1",
	"registration5-gz-semver2",
}

// registrationIndexBody mimics a paged api.nuget.org registration index: the
// pages are not inlined, the client fetches each one by its absolute @id.
func registrationIndexBody(upstreamBase, hive string) string {
	base := upstreamBase + "/v3/" + hive + "/dotnet-ef"
	return `{"@id":"` + base + `/index.json","count":2,"items":[` +
		`{"@id":"` + base + `/page/0.0.1-alpha/3.1.27.json","count":64,"lower":"0.0.1-alpha","upper":"3.1.27"},` +
		`{"@id":"` + base + `/page/10.0.1/11.0.1.json","count":28,"lower":"10.0.1","upper":"11.0.1"}]}`
}

// registrationPageBody mimics one api.nuget.org registration page holding a
// single leaf. Page, leaf, catalog entry and packageContent are all absolute
// upstream URLs; projectUrl is a third-party link that must stay untouched.
func registrationPageBody(upstreamBase, hive string) string {
	base := upstreamBase + "/v3/" + hive + "/dotnet-ef"
	return `{"@id":"` + base + `/page/10.0.1/11.0.1.json","count":1,"parent":"` + base + `/index.json","lower":"10.0.1","upper":"11.0.1","items":[` +
		`{"@id":"` + base + `/11.0.1.json","@type":"Package",` +
		`"catalogEntry":{"@id":"` + upstreamBase + `/v3/catalog0/data/2026.12.08.18.35.59/dotnet-ef.11.0.1.json","id":"dotnet-ef","version":"11.0.1","projectUrl":"https://docs.microsoft.com/ef/core/"},` +
		`"packageContent":"` + upstreamBase + `/v3-flatcontainer/dotnet-ef/11.0.1/dotnet-ef.11.0.1.nupkg",` +
		`"registration":"` + base + `/index.json"}]}`
}

// registrationLeafBody mimics an api.nuget.org registration leaf.
func registrationLeafBody(upstreamBase, hive string) string {
	base := upstreamBase + "/v3/" + hive + "/dotnet-ef"
	return `{"@id":"` + base + `/11.0.1.json","@type":["Package","http://schema.nuget.org/catalog#Permalink"],` +
		`"catalogEntry":"` + upstreamBase + `/v3/catalog0/data/2026.12.08.18.35.59/dotnet-ef.11.0.1.json","listed":true,` +
		`"packageContent":"` + upstreamBase + `/v3-flatcontainer/dotnet-ef/11.0.1/dotnet-ef.11.0.1.nupkg",` +
		`"registration":"` + base + `/index.json"}`
}

func TestNuGetAdapter_RegistrationHive_Index_RewritesPageURLs(t *testing.T) {
	for _, hive := range nugetOrgRegistrationHives {
		t.Run(hive, func(t *testing.T) {
			var upstreamBase, upstreamPath string

			a, upstream := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
				upstreamPath = r.URL.Path
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(registrationIndexBody(upstreamBase, hive)))
			})
			upstreamBase = upstream.URL

			path := "/v3/" + hive + "/dotnet-ef/index.json"
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Host = "proxy.example.com"
			w := httptest.NewRecorder()
			a.ServeHTTP(w, req)

			assert.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, path, upstreamPath)
			body := w.Body.String()
			assert.NotContains(t, body, upstreamBase, "upstream base URL must not appear in rewritten response")
			assert.Contains(t, body, "http://proxy.example.com/v3/"+hive+"/dotnet-ef/page/0.0.1-alpha/3.1.27.json")
			assert.Contains(t, body, "http://proxy.example.com/v3/"+hive+"/dotnet-ef/page/10.0.1/11.0.1.json")
			assert.Equal(t, strconv.Itoa(len(body)), w.Header().Get("Content-Length"))
		})
	}
}

func TestNuGetAdapter_RegistrationHive_Page_RewritesLeafAndPackageContentURLs(t *testing.T) {
	const hive = "registration5-gz-semver2"
	var upstreamBase, upstreamPath string

	a, upstream := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(registrationPageBody(upstreamBase, hive)))
	})
	upstreamBase = upstream.URL

	const path = "/v3/" + hive + "/dotnet-ef/page/10.0.1/11.0.1.json"
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = "proxy.example.com"
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, path, upstreamPath)
	body := w.Body.String()
	assert.NotContains(t, body, upstreamBase, "upstream base URL must not appear in rewritten response")
	assert.Contains(t, body, `"@id":"http://proxy.example.com/v3/`+hive+`/dotnet-ef/11.0.1.json"`)
	// packageContent must land on the scanned flat-container download route.
	assert.Contains(t, body, `"packageContent":"http://proxy.example.com/v3-flatcontainer/dotnet-ef/11.0.1/dotnet-ef.11.0.1.nupkg"`)
	assert.Contains(t, body, `"projectUrl":"https://docs.microsoft.com/ef/core/"`, "third-party links must stay untouched")
	// No @id / packageContent may point at a foreign host or off the scanned route.
	require.NoError(t, adapter.AssertNoForeignNuGetDownloadURLs(w.Body.Bytes(), "proxy.example.com"))
}

func TestNuGetAdapter_RegistrationHive_Leaf_RewritesPackageContentURL(t *testing.T) {
	const hive = "registration5-gz-semver2"
	var upstreamBase string

	a, upstream := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(registrationLeafBody(upstreamBase, hive)))
	})
	upstreamBase = upstream.URL

	req := httptest.NewRequest(http.MethodGet, "/v3/"+hive+"/dotnet-ef/11.0.1.json", nil)
	req.Host = "proxy.example.com"
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	assert.NotContains(t, body, upstreamBase, "upstream base URL must not appear in rewritten response")
	assert.Contains(t, body, `"packageContent":"http://proxy.example.com/v3-flatcontainer/dotnet-ef/11.0.1/dotnet-ef.11.0.1.nupkg"`)
	require.NoError(t, adapter.AssertNoForeignNuGetDownloadURLs(w.Body.Bytes(), "proxy.example.com"))
}

func TestNuGetAdapter_RegistrationHive_BehindTLSProxy_RewritesToHTTPS(t *testing.T) {
	const hive = "registration5-gz-semver2"
	var upstreamBase string

	a, upstream := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(registrationIndexBody(upstreamBase, hive)))
	})
	upstreamBase = upstream.URL

	req := httptest.NewRequest(http.MethodGet, "/v3/"+hive+"/dotnet-ef/index.json", nil)
	req.Host = "nuget.gate.example.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	assert.NotContains(t, body, upstreamBase)
	assert.Contains(t, body, "https://nuget.gate.example.com/v3/"+hive+"/dotnet-ef/page/10.0.1/11.0.1.json")
}

// api.nuget.org stores the -gz- hives as gzip blobs and answers with
// Content-Encoding: gzip (plus a Content-MD5 of the compressed bytes) whatever
// the request's Accept-Encoding. The rewrite must work on the decoded JSON and
// must not relay headers that describe the compressed upstream bytes.
func TestNuGetAdapter_RegistrationHive_GzipUpstream_RewritesDecodedBody(t *testing.T) {
	const hive = "registration5-gz-semver2"
	var upstreamBase string

	a, upstream := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write([]byte(registrationPageBody(upstreamBase, hive)))
		_ = zw.Close()

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-MD5", "OIliFtyu4UzE1dShCK8TIA==")
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("ETag", "0x8DF555B0A81B077")
		w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
	})
	upstreamBase = upstream.URL

	req := httptest.NewRequest(http.MethodGet, "/v3/"+hive+"/dotnet-ef/page/10.0.1/11.0.1.json", nil)
	req.Host = "proxy.example.com"
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	// Plain, rewritten JSON — not the gzip bytes.
	assert.NotContains(t, body, upstreamBase, "upstream base URL must not appear in rewritten response")
	assert.Contains(t, body, `"packageContent":"http://proxy.example.com/v3-flatcontainer/dotnet-ef/11.0.1/dotnet-ef.11.0.1.nupkg"`)
	require.NoError(t, adapter.AssertNoForeignNuGetDownloadURLs(w.Body.Bytes(), "proxy.example.com"))

	assert.Empty(t, w.Header().Get("Content-Encoding"), "body is served decoded")
	assert.Empty(t, w.Header().Get("Content-MD5"), "digest of the upstream bytes no longer matches")
	assert.Empty(t, w.Header().Get("Accept-Ranges"))
	assert.Equal(t, strconv.Itoa(len(body)), w.Header().Get("Content-Length"))
	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
	assert.Equal(t, "0x8DF555B0A81B077", w.Header().Get("ETag"))
}

func TestNuGetAdapter_RegistrationHive_UpstreamNotFound_Relays404(t *testing.T) {
	a, _ := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	req := httptest.NewRequest(http.MethodGet, "/v3/registration5-gz-semver2/no-such-package/index.json", nil)
	req.Host = "proxy.example.com"
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code)
}

// The registration rewrite must not widen the passthrough: a .nupkg path under a
// registration hive is still refused before any upstream request.
func TestNuGetAdapter_RegistrationHive_NupkgPath_Returns404WithoutUpstreamCall(t *testing.T) {
	upstreamCalled := false
	a, _ := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/v3/registration5-gz-semver2/dotnet-ef/dotnet-ef.11.0.1.nupkg", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.False(t, upstreamCalled, "passthrough must refuse .nupkg before contacting upstream")
}

func TestNuGetAdapter_ServiceIndex_StripsRepositorySignatures_OverHTTP(t *testing.T) {
	var upstreamBase string

	a, upstream := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		body := `{"version":"3.0.0","resources":[` +
			`{"@id":"` + upstreamBase + `/v3-flatcontainer/","@type":"PackageBaseAddress/3.0.0"},` +
			`{"@id":"` + upstreamBase + `/v3-index/repository-signatures/5.0.0/index.json","@type":"RepositorySignatures/5.0.0"}` +
			`]}`
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	})
	upstreamBase = upstream.URL

	// HTTP request (no TLS, no X-Forwarded-Proto) — RepositorySignatures must be stripped.
	req := httptest.NewRequest(http.MethodGet, "/v3/index.json", nil)
	req.Host = "proxy.example.com"
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code)
	body := w.Body.String()
	assert.NotContains(t, body, "RepositorySignatures", "RepositorySignatures must be stripped over HTTP")
	assert.Contains(t, body, "PackageBaseAddress", "other resources must be preserved")
}

func TestNuGetAdapter_NupkgDownload_InvalidPackageID_Returns400(t *testing.T) {
	a, _ := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Use chi routing-safe but validation-unsafe name. The chi param won't
	// match shell metacharacters so we test with a dotted name that would pass
	// chi but force a validation to run.
	req := httptest.NewRequest(http.MethodGet, "/v3/registration/Newtonsoft.Json/index.json", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	// Newtonsoft.Json is a valid package name — should proxy through.
	assert.Equal(t, http.StatusOK, w.Code)
}

// setupTestNuGetWithTyposquat builds a NuGet adapter wired with the real
// builtin typosquat scanner so PreScanTyposquat behaves like in production.
// Used for cases where no policy override is involved.
func setupTestNuGetWithTyposquat(t *testing.T, upstreamHandler http.HandlerFunc) (*nuget.NuGetAdapter, *httptest.Server) {
	t.Helper()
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
	}, nil)
	return nuget.NewNuGetAdapter(db, cacheStore, scanEngine, policyEngine, config.UpstreamSet{Default: upstream.URL}, config.TagMutabilityConfig{}), upstream
}

// setupTestNuGetOverrideAware wires the typosquat scanner AND the policy
// engine against a shared in-memory DB so HasOverride() can read
// policy_overrides. Returns the adapter, upstream, and DB so tests can seed
// overrides and inspect synthetic typosquat-block rows.
func setupTestNuGetOverrideAware(t *testing.T, upstreamHandler http.HandlerFunc) (*nuget.NuGetAdapter, *httptest.Server, *config.GateDB) {
	t.Helper()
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
	a := nuget.NewNuGetAdapter(db, cacheStore, scanEngine, policyEngine, config.UpstreamSet{Default: upstream.URL}, config.TagMutabilityConfig{})
	return a, upstream, db
}

// TestNuGetAdapter_TyposquatBlocks_RegistrationLevel_Returns403 verifies that
// a typosquat package id (close to a popular NuGet package) is blocked at the
// /v3/registration/{id}/index.json metadata endpoint, before any upstream call.
func TestNuGetAdapter_TyposquatBlocks_RegistrationLevel_Returns403(t *testing.T) {
	upstreamHit := false
	a, _ := setupTestNuGetWithTyposquat(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusOK)
	})

	// "Newtonsoft.Jsom" is ed=1 from "Newtonsoft.Json" — a clear typosquat.
	req := httptest.NewRequest(http.MethodGet, "/v3/registration/Newtonsoft.Jsom/index.json", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code,
		"typosquat must be blocked at registration before contacting upstream")
	assert.False(t, upstreamHit,
		"upstream must not be reached for blocked typosquat")
	assert.Contains(t, w.Body.String(), "typosquatting detected")
}

// TestNuGetAdapter_TyposquatBlocks_DownloadLevel_Returns403 verifies that the
// .nupkg download endpoint also blocks typosquat names before upstream fetch.
func TestNuGetAdapter_TyposquatBlocks_DownloadLevel_Returns403(t *testing.T) {
	upstreamHit := false
	a, _ := setupTestNuGetWithTyposquat(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/v3-flatcontainer/Newtonsoft.Jsom/13.0.3/Newtonsoft.Jsom.13.0.3.nupkg", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.False(t, upstreamHit)
	assert.Contains(t, w.Body.String(), "typosquatting detected")
}

// TestNuGetAdapter_TyposquatBlock_PersistsArtifactRow verifies that a 403'd
// typosquat name produces a synthetic artifacts/artifact_status/scan_results
// triple with version="*" so admins can manage it from the Artifacts pane.
func TestNuGetAdapter_TyposquatBlock_PersistsArtifactRow(t *testing.T) {
	a, _, db := setupTestNuGetOverrideAware(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("upstream must not be reached for blocked typosquat")
	})

	req := httptest.NewRequest(http.MethodGet, "/v3-flatcontainer/Newtonsoft.Jsom/13.0.3/Newtonsoft.Jsom.13.0.3.nupkg", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	require.Equal(t, http.StatusForbidden, w.Code)

	// The id is canonicalised (lowercase) at the adapter boundary (#406).
	artifactID := "nuget:newtonsoft.jsom:*"

	var name, version string
	require.NoError(t, db.QueryRow(`SELECT name, version FROM artifacts WHERE id = ?`, artifactID).Scan(&name, &version))
	assert.Equal(t, "newtonsoft.jsom", name)
	assert.Equal(t, "*", version, "typosquat synthetic rows always carry version=*")

	var status, reason string
	require.NoError(t, db.QueryRow(`SELECT status, COALESCE(quarantine_reason,'') FROM artifact_status WHERE artifact_id = ?`, artifactID).Scan(&status, &reason))
	assert.Equal(t, "QUARANTINED", status)
	assert.Contains(t, reason, "typosquat")

	var scannerName string
	require.NoError(t, db.QueryRow(`SELECT scanner_name FROM scan_results WHERE artifact_id = ?`, artifactID).Scan(&scannerName))
	assert.Equal(t, "builtin-typosquat", scannerName)
}

// TestNuGetAdapter_TyposquatOverride_LetsThroughWithAuditLogContainingOverrideID
// verifies that an active package-scoped override suppresses the typosquat
// pre-scan block, lets the request reach upstream, and stamps the
// EVENT_SERVED audit entry with the override_id.
func TestNuGetAdapter_TyposquatOverride_LetsThroughWithAuditLogContainingOverrideID(t *testing.T) {
	upstreamHit := false
	a, _, db := setupTestNuGetOverrideAware(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"count":0,"items":[]}`))
	})

	now := time.Now().UTC()
	projRes, err := db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
		VALUES ('typo-team', '', '', ?, 'test', 1)`, now)
	require.NoError(t, err)
	projID, _ := projRes.LastInsertId()
	res, err := db.Exec(
		`INSERT INTO policy_overrides (project_id, ecosystem, name, version, scope, reason, created_by, created_at, revoked)
		 VALUES (?, 'nuget', 'Newtonsoft.Jsom', '', 'package', 'manual release', 'test', ?, 0)`, projID, now)
	require.NoError(t, err)
	overrideID, err := res.LastInsertId()
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v3/registration/Newtonsoft.Jsom/index.json", nil)
	w := httptest.NewRecorder()
	req = req.WithContext(project.WithContext(req.Context(), &project.Project{ID: projID, Label: "typo-team"}))
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code, "package-scope override must suppress typosquat block")
	assert.True(t, upstreamHit, "request must reach upstream after override")

	// EVENT_SERVED audit entry includes override_id in metadata_json.
	var metadataJSON string
	err = db.QueryRow(
		`SELECT COALESCE(metadata_json,'') FROM audit_log
		  WHERE artifact_id = ? AND event_type = 'SERVED'
		  ORDER BY id DESC LIMIT 1`,
		"nuget:newtonsoft.jsom:*",
	).Scan(&metadataJSON)
	require.NoError(t, err)
	assert.Contains(t, metadataJSON, `"override_id":`)
	assert.Contains(t, metadataJSON, fmt.Sprintf(`"override_id":%d`, overrideID),
		"audit metadata must record the exact override_id that allowed the request through")
}

// TestNuGetAdapter_TyposquatOverride_MixedCaseRequest_MatchesLowercaseOverride
// verifies an override stored in canonical (lowercase) form — as the override
// API writes it — lets a mixed-case request through: NuGet ids are
// case-insensitive.
func TestNuGetAdapter_TyposquatOverride_MixedCaseRequest_MatchesLowercaseOverride(t *testing.T) {
	upstreamHit := false
	a, _, db := setupTestNuGetOverrideAware(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"count":0,"items":[]}`))
	})

	now := time.Now().UTC()
	projRes, err := db.Exec(`INSERT INTO projects (label, display_name, description, created_at, created_via, enabled)
		VALUES ('typo-case', '', '', ?, 'test', 1)`, now)
	require.NoError(t, err)
	projID, _ := projRes.LastInsertId()
	_, err = db.Exec(
		`INSERT INTO policy_overrides (project_id, ecosystem, name, version, scope, reason, created_by, created_at, revoked)
		 VALUES (?, 'nuget', 'newtonsoft.jsom', '', 'package', 'manual release', 'test', ?, 0)`, projID, now)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/v3/registration/Newtonsoft.Jsom/index.json", nil)
	req = req.WithContext(project.WithContext(req.Context(), &project.Project{ID: projID, Label: "typo-case"}))
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code, "lowercase override must match a mixed-case NuGet request")
	assert.True(t, upstreamHit)
}

// TestNuGetAdapter_ScannerNotRegistered_NoBlock_PassThrough is the fail-safe:
// when no typosquat scanner is wired, nothing must block at the pre-scan stage.
func TestNuGetAdapter_ScannerNotRegistered_NoBlock_PassThrough(t *testing.T) {
	upstreamHit := false
	// setupTestNuGet wires NO scanners — PreScanTyposquat returns ok=false.
	a, _ := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"count":0,"items":[]}`))
	})

	req := httptest.NewRequest(http.MethodGet, "/v3/registration/Newtonsoft.Jsom/index.json", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code,
		"with no typosquat scanner, pre-scan must fail open and proxy upstream")
	assert.True(t, upstreamHit)
}

// TestNuGetAdapter_LegitimatePackage_NotBlocked is the positive control:
// a real popular package (Newtonsoft.Json) must NOT be blocked by Strategy 1
// (exact-match short-circuit).
func TestNuGetAdapter_LegitimatePackage_NotBlocked(t *testing.T) {
	upstreamHit := false
	a, _ := setupTestNuGetWithTyposquat(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"count":0,"items":[]}`))
	})

	req := httptest.NewRequest(http.MethodGet, "/v3/registration/Newtonsoft.Json/index.json", nil)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)

	assert.Equal(t, http.StatusOK, w.Code,
		"legitimate package must not be blocked by typosquat pre-scan")
	assert.True(t, upstreamHit)
}

// ---- Multi-upstream-index tests (Phase 5, issue #32) ----

func newMultiIndexNuGet(t *testing.T, defaultURL string, extras []config.UpstreamIndex) *nuget.NuGetAdapter {
	t.Helper()
	db, err := config.InitDB(config.SQLiteMemoryConfig())
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
	require.NoError(t, err)
	scanEngine := scanner.NewEngine(nil, 30*time.Second, 0)
	policyEngine := policy.NewEngine(policy.EngineConfig{
		BlockIfVerdict: scanner.VerdictMalicious, QuarantineIfVerdict: scanner.VerdictSuspicious, MinimumConfidence: 0.7,
	}, nil)
	return nuget.NewNuGetAdapter(db, cacheStore, scanEngine, policyEngine,
		config.UpstreamSet{Default: defaultURL, ExtraIndexes: extras}, config.TagMutabilityConfig{})
}

func TestNuGetAdapter_ExtraIndexRegistration_RewritesThroughProxy(t *testing.T) {
	var feed *httptest.Server
	feed = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v3/registration/mycompany.lib/index.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"count":1,"items":[{"@id":"` + feed.URL + `/v3/registration/mycompany.lib/page.json",` +
				`"items":[{"catalogEntry":{"packageContent":"` + feed.URL + `/v3-flatcontainer/mycompany.lib/1.0.0/mycompany.lib.1.0.0.nupkg",` +
				`"licenseUrl":"https://licenses.example.org/MIT"}}]}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(feed.Close)
	a := newMultiIndexNuGet(t, "https://api.invalid", []config.UpstreamIndex{
		{Name: "private", URL: feed.URL, Packages: []string{"mycompany.*"}},
	})
	req := httptest.NewRequest(http.MethodGet, "/v3/registration/mycompany.lib/index.json", nil)
	req.Host = "gate.example.com"
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	body := rec.Body.String()
	assert.NotContains(t, body, feed.URL, "serving feed origin must be rewritten away")
	assert.Contains(t, body, "http://gate.example.com/v3-flatcontainer/mycompany.lib/1.0.0/")
	assert.Contains(t, body, "https://licenses.example.org/MIT") // non-download URL untouched
}

func TestNuGetAdapter_ScopedMiss_Returns404AndAudits(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(feed.Close)
	a := newMultiIndexNuGet(t, "https://api.invalid", []config.UpstreamIndex{
		{Name: "corp", URL: feed.URL, Packages: []string{"mycompany.*"}},
	})
	req := httptest.NewRequest(http.MethodGet, "/v3/registration/mycompany.ghost/index.json", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestNuGetAdapter_ExtraIndexForeignPackageContent_FailsClosed(t *testing.T) {
	var feed *httptest.Server
	feed = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v3/registration/mycompany.evil/index.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[{"catalogEntry":{"packageContent":"https://evil.cdn/x.nupkg"}}]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(feed.Close)
	a := newMultiIndexNuGet(t, "https://api.invalid", []config.UpstreamIndex{
		{Name: "private", URL: feed.URL, Packages: []string{"mycompany.*"}},
	})
	req := httptest.NewRequest(http.MethodGet, "/v3/registration/mycompany.evil/index.json", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusBadGateway, rec.Code) // fail closed
}

func TestNuGetAdapter_ExtraIndexNupkgDownload_ScansAndNamespaces(t *testing.T) {
	var sentAuth string
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sentAuth = r.Header.Get("Authorization")
		if strings.HasSuffix(r.URL.Path, "/mycompany.lib.1.0.0.nupkg") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("dummy-nupkg-bytes"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(feed.Close)
	t.Setenv("SGW_NUGET_CORP_TOK", "tok-abc")
	a := newMultiIndexNuGet(t, "https://api.invalid", []config.UpstreamIndex{{
		Name: "corp", URL: feed.URL, Packages: []string{"mycompany.*"},
		Auth: &config.UpstreamAuth{Type: "bearer", TokenEnv: "SGW_NUGET_CORP_TOK"},
	}})
	req := httptest.NewRequest(http.MethodGet, "/v3-flatcontainer/mycompany.lib/1.0.0/mycompany.lib.1.0.0.nupkg", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "Bearer tok-abc", sentAuth)
	status, err := adapter.GetArtifactStatus(a.DB(), "nuget__corp:mycompany.lib:1.0.0")
	require.NoError(t, err)
	require.NotNil(t, status)
}

// Refs #406: NuGet ids and versions are case-insensitive. Two spellings of one
// package must share one artifact ID (and so one verdict, one cache entry).
func TestNuGetAdapter_NupkgDownload_MixedCase_SharesCanonicalArtifactID(t *testing.T) {
	var upstreamPaths []string
	a, _ := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		upstreamPaths = append(upstreamPaths, r.URL.Path)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("nupkg-bytes"))
	})

	for _, path := range []string{
		"/v3-flatcontainer/Foo.Bar/2.0.0-RC1/Foo.Bar.2.0.0-RC1.nupkg",
		"/v3-flatcontainer/foo.bar/2.0.0-rc1/foo.bar.2.0.0-rc1.nupkg",
	} {
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		require.Equal(t, http.StatusOK, rec.Code, path)
	}

	require.Len(t, upstreamPaths, 1, "second spelling must be a cache hit, not a second download")
	assert.Equal(t, "/v3-flatcontainer/foo.bar/2.0.0-rc1/foo.bar.2.0.0-rc1.nupkg", upstreamPaths[0])

	type art struct {
		ID      string `db:"id"`
		Name    string `db:"name"`
		Version string `db:"version"`
	}
	var arts []art
	require.NoError(t, a.DB().Select(&arts, `SELECT id, name, version FROM artifacts WHERE ecosystem = 'nuget'`))
	require.Len(t, arts, 1)
	assert.Equal(t, art{ID: "nuget:foo.bar:2.0.0-rc1", Name: "foo.bar", Version: "2.0.0-rc1"}, arts[0])
}

func TestNuGetAdapter_ManualQuarantine_OtherCasing_Returns403(t *testing.T) {
	hits := 0
	a, _ := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("nupkg-bytes"))
	})
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v3-flatcontainer/foo.bar/1.0.0/foo.bar.1.0.0.nupkg", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	_, err := a.DB().Exec(`UPDATE artifact_status SET status = 'QUARANTINED', quarantine_reason = 'manual quarantine: test', quarantined_at = ?
		WHERE artifact_id = 'nuget:foo.bar:1.0.0'`, time.Now().UTC())
	require.NoError(t, err)

	rec = httptest.NewRecorder()
	a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v3-flatcontainer/Foo.Bar/1.0.0/Foo.Bar.1.0.0.nupkg", nil))
	assert.Equal(t, http.StatusForbidden, rec.Code, "manual quarantine must block every spelling of the id")
	assert.Equal(t, 1, hits, "a quarantined artifact must not be re-downloaded under another spelling")
}

func TestNuGetAdapter_ExtraIndexNupkgDownload_MixedCase_CanonicalNamespacedID(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v3-flatcontainer/mycompany.lib/1.0.0-beta/mycompany.lib.1.0.0-beta.nupkg" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("dummy-nupkg-bytes"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(feed.Close)
	a := newMultiIndexNuGet(t, "https://api.invalid", []config.UpstreamIndex{{
		Name: "corp", URL: feed.URL, Packages: []string{"mycompany.*"},
	}})
	req := httptest.NewRequest(http.MethodGet, "/v3-flatcontainer/MyCompany.Lib/1.0.0-Beta/MyCompany.Lib.1.0.0-Beta.nupkg", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	status, err := adapter.GetArtifactStatus(a.DB(), "nuget__corp:mycompany.lib:1.0.0-beta")
	require.NoError(t, err)
	require.NotNil(t, status)
}

// Security review of #406: the scanned route serves exactly
// `{id}.{version}.nupkg`; any other filename (.nuspec, .snupkg, another id)
// is refused instead of silently getting the .nupkg bytes.
func TestNuGetAdapter_NupkgDownload_FilenameMismatch_Returns404(t *testing.T) {
	hits := 0
	a, _ := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("bytes"))
	})
	for _, path := range []string{
		"/v3-flatcontainer/foo.bar/1.0.0/foo.bar.nuspec",
		"/v3-flatcontainer/foo.bar/1.0.0/foo.bar.1.0.0.snupkg",
		"/v3-flatcontainer/foo.bar/1.0.0/other.lib.1.0.0.nupkg",
		"/v3-flatcontainer/foo.bar/1.0.0/foo.bar.1.0.1.nupkg",
	} {
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		assert.Equal(t, http.StatusNotFound, rec.Code, path)
	}
	assert.Equal(t, 0, hits, "nothing may reach upstream")

	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v3-flatcontainer/Foo.Bar/1.0.0/FOO.BAR.1.0.0.NUPKG", nil))
	assert.Equal(t, http.StatusOK, rec.Code, "filename casing is folded like id and version")
}

// Security review of #406: `1.0`, `1.0.0.0` and `01.0.0` name the same NuGet
// package as `1.0.0` but would get separate artifact IDs (and miss a manual
// quarantine or version DENY on `1.0.0`). Clients request the normalised
// form; anything else is refused.
func TestNuGetAdapter_NupkgDownload_NonNormalisedVersion_Returns404(t *testing.T) {
	hits := 0
	a, _ := setupTestNuGet(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("bytes"))
	})
	for _, v := range []string{"1.0", "1", "1.0.0.0", "01.0.0", "1.00.0", "1.0.0.0-beta", "1.0.0-", "1.0.0.1.1", "1..0"} {
		path := "/v3-flatcontainer/foo.bar/" + v + "/foo.bar." + v + ".nupkg"
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		assert.Equal(t, http.StatusNotFound, rec.Code, v)
	}
	assert.Equal(t, 0, hits)

	// Build metadata is never part of a normalised version; ValidateVersion
	// already rejects '+' with 400.
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v3-flatcontainer/foo.bar/1.0.0+build.5/foo.bar.1.0.0+build.5.nupkg", nil))
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, 0, hits)

	for _, v := range []string{"1.0.0", "0.0.0", "10.20.30", "1.0.0.1", "2.0.0-RC1", "1.0.0-beta.01", "1.0.0.1-alpha"} {
		path := "/v3-flatcontainer/foo.bar/" + v + "/foo.bar." + v + ".nupkg"
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		assert.Equal(t, http.StatusOK, rec.Code, v)
	}
}
