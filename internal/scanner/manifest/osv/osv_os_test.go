package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/manifest"
)

// mockOSV answers like real OSV: only release-qualified OS ecosystems match.
func mockOSV(t *testing.T, seen *[]batchQuery, mu *sync.Mutex) *httptest.Server {
	t.Helper()
	known := map[string]string{
		"Alpine:v3.20|openssl":   "CVE-2024-0001",
		"Debian:12|openssl":      "CVE-2024-0002",
		"Ubuntu:22.04:LTS|glibc": "CVE-2024-0003",
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			var req batchReq
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			mu.Lock()
			*seen = append(*seen, req.Queries...)
			mu.Unlock()
			resp := batchResp{Results: make([]batchResult, len(req.Queries))}
			for i, q := range req.Queries {
				if id, ok := known[q.Package.Ecosystem+"|"+q.Package.Name]; ok {
					resp.Results[i].Vulns = append(resp.Results[i].Vulns, struct {
						ID string `json:"id"`
					}{ID: id})
				}
			}
			_ = json.NewEncoder(w).Encode(resp)
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			var eco, name string
			for k, v := range known {
				if v == id {
					parts := strings.SplitN(k, "|", 2)
					eco, name = parts[0], parts[1]
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       id,
				"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}},
				"affected": []map[string]any{{
					"package": map[string]string{"name": name, "ecosystem": eco},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "9.9.9"}}}},
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestOSVManifestScanner_OSPackages_QueriesReleaseQualifiedEcosystem(t *testing.T) {
	var (
		seen []batchQuery
		mu   sync.Mutex
	)
	srv := mockOSV(t, &seen, &mu)
	defer srv.Close()

	sbom := []byte(`{"bomFormat":"CycloneDX","components":[
	  {"type":"operating-system","name":"ubuntu","version":"22.04"},
	  {"type":"library","name":"libcrypto3","version":"3.3.1-r0","purl":"pkg:apk/alpine/libcrypto3@3.3.1-r0?upstream=openssl&distro=alpine-3.20.3"},
	  {"type":"library","name":"libssl3","version":"3.0.11-1~deb12u2","purl":"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?upstream=openssl&distro=debian-12"},
	  {"type":"library","name":"libc6","version":"2.35-0ubuntu3.8","purl":"pkg:deb/ubuntu/libc6@2.35-0ubuntu3.8?upstream=glibc"}
	]}`)
	s := New(Config{APIURL: srv.URL, Timeout: 2 * time.Second})
	out, err := s.Scan(context.Background(), manifest.Manifest{SBOMBytes: sbom})
	require.NoError(t, err)
	assert.Equal(t, "ok", out.Status)

	ecos := map[string]bool{}
	for _, q := range seen {
		ecos[q.Package.Ecosystem] = true
	}
	assert.True(t, ecos["Alpine:v3.20"], "queried: %v", seen)
	assert.True(t, ecos["Debian:12"], "queried: %v", seen)
	assert.True(t, ecos["Ubuntu:22.04:LTS"], "queried: %v", seen)
	for e := range ecos {
		assert.NotContains(t, []string{"Alpine", "Debian", "Ubuntu"}, e, "bare OS ecosystem queried")
	}

	require.Len(t, out.Findings, 3)
	byPkg := map[string]manifest.Finding{}
	for _, f := range out.Findings {
		byPkg[f.PackageName] = f
	}
	// Findings keep the SBOM's binary package name and the base ecosystem, so
	// they line up with the component inventory; fixed version is resolved
	// against the qualified ecosystem + source name.
	assert.Equal(t, "CVE-2024-0001", byPkg["libcrypto3"].CVEID)
	assert.Equal(t, "Alpine", byPkg["libcrypto3"].Ecosystem)
	assert.Equal(t, "9.9.9", byPkg["libcrypto3"].FixedVersion)
	assert.Equal(t, "Debian", byPkg["libssl3"].Ecosystem)
	assert.Equal(t, "Ubuntu", byPkg["libc6"].Ecosystem)
	assert.Equal(t, "9.9.9", byPkg["libc6"].FixedVersion)
}

func TestOSVManifestScanner_OSPackageWithoutRelease_SkippedAndCounted(t *testing.T) {
	var (
		seen []batchQuery
		mu   sync.Mutex
	)
	srv := mockOSV(t, &seen, &mu)
	defer srv.Close()

	before := testutil.ToFloat64(osPackagesSkippedTotal.WithLabelValues("Alpine"))
	sbom := []byte(`{"bomFormat":"CycloneDX","components":[
	  {"type":"library","name":"openssl","version":"3.3.1-r0","purl":"pkg:apk/alpine/openssl@3.3.1-r0"},
	  {"type":"library","name":"requests","version":"2.31.0","purl":"pkg:pypi/requests@2.31.0"}
	]}`)
	s := New(Config{APIURL: srv.URL, Timeout: 2 * time.Second})
	out, err := s.Scan(context.Background(), manifest.Manifest{SBOMBytes: sbom})
	require.NoError(t, err)
	assert.Equal(t, "ok", out.Status, "missing release is best-effort, not a scan error")
	assert.Empty(t, out.Findings)
	for _, q := range seen {
		assert.NotEqual(t, "Alpine", q.Package.Ecosystem, "bare Alpine must not be queried")
	}
	assert.Len(t, seen, 1, "only the PyPI package is queried")
	assert.Equal(t, before+1, testutil.ToFloat64(osPackagesSkippedTotal.WithLabelValues("Alpine")))
}
