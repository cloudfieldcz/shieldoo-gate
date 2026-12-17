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

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/manifest"
)

// mockRecord is one OSV record served by mockOSV, shaped like the real data
// (checked against api.osv.dev): per-CVE distro records carry the CVE only in
// upstream[], roll-ups list every CVE (and the distro record IDs) there.
type mockRecord struct {
	eco, name, fixed string
	upstream         []string
	vector           string
}

// mockOSVServer answers like real OSV: a query matches only by exact
// (release-qualified ecosystem, name, version).
type mockOSVServer struct {
	t       *testing.T
	mu      sync.Mutex
	seen    []batchQuery
	matches map[string][]string // "eco|name|version" -> vuln IDs
	records map[string]mockRecord
}

func (m *mockOSVServer) handler(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/v1/querybatch":
		var req batchReq
		require.NoError(m.t, json.NewDecoder(r.Body).Decode(&req))
		m.mu.Lock()
		m.seen = append(m.seen, req.Queries...)
		m.mu.Unlock()
		resp := batchResp{Results: make([]batchResult, len(req.Queries))}
		for i, q := range req.Queries {
			for _, id := range m.matches[q.Package.Ecosystem+"|"+q.Package.Name+"|"+q.Version] {
				resp.Results[i].Vulns = append(resp.Results[i].Vulns, struct {
					ID string `json:"id"`
				}{ID: id})
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		rec, ok := m.records[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body := map[string]any{
			"id":       id,
			"upstream": rec.upstream,
			"affected": []map[string]any{{
				"package": map[string]string{"name": rec.name, "ecosystem": rec.eco},
				"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": rec.fixed}}}},
			}},
		}
		if rec.vector != "" {
			body["severity"] = []map[string]string{{"type": "CVSS_V3", "score": rec.vector}}
		}
		_ = json.NewEncoder(w).Encode(body)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (m *mockOSVServer) queried() []batchQuery {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]batchQuery(nil), m.seen...)
}

const vecHigh = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" // 7.5

func newMockOSV(t *testing.T) (*mockOSVServer, *httptest.Server) {
	m := &mockOSVServer{
		t: t,
		matches: map[string][]string{
			"Alpine:v3.20|openssl|3.3.1-r0": {"ALPINE-CVE-2024-5535"},
			"Debian:12|openssl|3.0.11-1~deb12u2": {
				"DEBIAN-CVE-2024-0727", "DEBIAN-CVE-2024-6119", "DSA-5764-1", "DLA-9999-1",
			},
			"Debian:12|glibc|2.36-9+deb12u4":          {"DEBIAN-CVE-2023-4911"},
			"Ubuntu:22.04:LTS|glibc|2.35-0ubuntu3.8":  {"UBUNTU-CVE-2024-2961", "USN-6737-1"},
			"AlmaLinux:9|openssl-libs|1:3.0.7-24.el9": {"ALSA-2024:2447"},
		},
		records: map[string]mockRecord{
			"ALPINE-CVE-2024-5535": {eco: "Alpine:v3.20", name: "openssl", fixed: "3.3.1-r1", upstream: []string{"CVE-2024-5535"}, vector: vecHigh},
			"DEBIAN-CVE-2024-0727": {eco: "Debian:12", name: "openssl", fixed: "3.0.13-1~deb12u1", upstream: []string{"CVE-2024-0727"}},
			"DEBIAN-CVE-2024-6119": {eco: "Debian:12", name: "openssl", fixed: "3.0.14-1~deb12u2", upstream: []string{"CVE-2024-6119"}},
			// Roll-up fully covered by DEBIAN-CVE-2024-6119: dropped.
			"DSA-5764-1": {eco: "Debian:12", name: "openssl", fixed: "3.0.14-1~deb12u2", upstream: []string{"CVE-2024-6119", "DEBIAN-CVE-2024-6119"}},
			// Roll-up for a CVE without a per-CVE record in the result: mapped to it.
			"DLA-9999-1":           {eco: "Debian:12", name: "openssl", fixed: "3.0.15-1~deb12u1", upstream: []string{"CVE-2024-9143", "DEBIAN-CVE-2024-9143"}},
			"DEBIAN-CVE-2023-4911": {eco: "Debian:12", name: "glibc", fixed: "2.36-9+deb12u3", upstream: []string{"CVE-2023-4911"}},
			"UBUNTU-CVE-2024-2961": {eco: "Ubuntu:22.04:LTS", name: "glibc", fixed: "2.35-0ubuntu3.9", upstream: []string{"CVE-2024-2961"}},
			"USN-6737-1":           {eco: "Ubuntu:22.04:LTS", name: "glibc", fixed: "2.35-0ubuntu3.9", upstream: []string{"CVE-2024-2961", "UBUNTU-CVE-2024-2961"}},
			"ALSA-2024:2447":       {eco: "AlmaLinux:9", name: "openssl-libs", fixed: "1:3.0.7-27.el9", upstream: []string{"CVE-2023-5678", "CVE-2024-0727"}},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(m.handler))
	t.Cleanup(srv.Close)
	return m, srv
}

// Real-world SBOM shapes: syft purls with distro/upstream qualifiers, a Trivy
// component with aquasecurity:trivy:Src* properties and a bare distro
// qualifier, a Trivy deb package whose release comes from the OS component,
// and a syft rpm purl whose upstream is a src.rpm file name.
const realWorldSBOM = `{"bomFormat":"CycloneDX","components":[
  {"type":"operating-system","name":"ubuntu","version":"22.04"},
  {"type":"library","name":"libcrypto3","version":"3.3.1-r0",
   "purl":"pkg:apk/alpine/libcrypto3@3.3.1-r0?arch=x86_64&distro=3.20.3",
   "properties":[{"name":"aquasecurity:trivy:SrcName","value":"openssl"},{"name":"aquasecurity:trivy:SrcVersion","value":"3.3.1-r0"}]},
  {"type":"library","name":"libssl3","version":"3.0.11-1~deb12u2",
   "purl":"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&upstream=openssl&distro=debian-12"},
  {"type":"library","name":"libc-bin","version":"2.36-9+deb12u4+b1",
   "purl":"pkg:deb/debian/libc-bin@2.36-9+deb12u4+b1?arch=amd64&upstream=glibc%402.36-9%2Bdeb12u4&distro=debian-12"},
  {"type":"library","name":"libc6","version":"2.35-0ubuntu3.8",
   "purl":"pkg:deb/ubuntu/libc6@2.35-0ubuntu3.8?arch=amd64",
   "properties":[{"name":"aquasecurity:trivy:SrcName","value":"glibc"},{"name":"aquasecurity:trivy:SrcVersion","value":"2.35"},{"name":"aquasecurity:trivy:SrcRelease","value":"0ubuntu3.8"}]},
  {"type":"library","name":"openssl-libs","version":"1:3.0.7-24.el9",
   "purl":"pkg:rpm/almalinux/openssl-libs@1:3.0.7-24.el9?arch=x86_64&upstream=openssl-3.0.7-24.el9.src.rpm&distro=almalinux-9.4"}
]}`

func TestOSVManifestScanner_OSPackages_QueriesReleaseQualifiedSourcePackages(t *testing.T) {
	m, srv := newMockOSV(t)
	s := New(Config{APIURL: srv.URL, Timeout: 2 * time.Second})
	out, err := s.Scan(context.Background(), manifest.Manifest{SBOMBytes: []byte(realWorldSBOM)})
	require.NoError(t, err)
	assert.Equal(t, "ok", out.Status)

	got := map[string]bool{}
	for _, q := range m.queried() {
		got[q.Package.Ecosystem+"|"+q.Package.Name+"|"+q.Version] = true
		assert.NotContains(t, []string{"Alpine", "Debian", "Ubuntu", "AlmaLinux"}, q.Package.Ecosystem, "bare OS ecosystem queried")
	}
	for k := range m.matches {
		assert.True(t, got[k], "expected query %s, got %v", k, got)
	}

	byKey := map[string]manifest.Finding{}
	for _, f := range out.Findings {
		byKey[f.PackageName+"|"+f.CVEID] = f
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	assert.ElementsMatch(t, []string{
		"libcrypto3|CVE-2024-5535",
		"libssl3|CVE-2024-0727",
		"libssl3|CVE-2024-6119", // DSA-5764-1 dropped: covered
		"libssl3|CVE-2024-9143", // DLA-9999-1 mapped to its only CVE
		"libc-bin|CVE-2023-4911",
		"libc6|CVE-2024-2961", // USN-6737-1 dropped: covered
		"openssl-libs|ALSA-2024:2447",
	}, keys)
	assert.Len(t, out.Findings, 7, "no duplicate finding per (cve, package)")

	f := byKey["libcrypto3|CVE-2024-5535"]
	assert.Equal(t, "Alpine", f.Ecosystem)
	assert.Equal(t, "3.3.1-r0", f.PackageVersion, "finding keeps the binary version")
	assert.Equal(t, "3.3.1-r1", f.FixedVersion)
	assert.Equal(t, scanner.SeverityHigh, f.Severity)
	assert.Equal(t, "https://osv.dev/vulnerability/ALPINE-CVE-2024-5535", f.URL, "URL keeps the OSV record")
	assert.Equal(t, "https://osv.dev/vulnerability/DLA-9999-1", byKey["libssl3|CVE-2024-9143"].URL)
	assert.Equal(t, "2.35-0ubuntu3.9", byKey["libc6|CVE-2024-2961"].FixedVersion)
	assert.Equal(t, "Ubuntu", byKey["libc6|CVE-2024-2961"].Ecosystem)
	assert.Equal(t, "1:3.0.7-27.el9", byKey["openssl-libs|ALSA-2024:2447"].FixedVersion)
}

// The point of reporting CVE IDs: OSV and Trivy findings for the same OS CVE
// merge into one finding detected by both.
func TestOSVManifestScanner_OSFindingWithTrivy_MergesIntoOneFinding(t *testing.T) {
	_, srv := newMockOSV(t)
	s := New(Config{APIURL: srv.URL, Timeout: 2 * time.Second})
	osvOut, err := s.Scan(context.Background(), manifest.Manifest{SBOMBytes: []byte(realWorldSBOM)})
	require.NoError(t, err)
	osvOut.ScannerID = "osv"
	trivyOut := manifest.ScanOutcome{ScannerID: "trivy", Findings: []manifest.Finding{{
		CVEID: "CVE-2024-0727", PackageName: "libssl3", PackageVersion: "3.0.11-1~deb12u2",
		Ecosystem: "debian", Severity: scanner.SeverityMedium, CVSSScore: 5.5,
	}}}

	var hits []manifest.AggregatedFinding
	for _, f := range manifest.Aggregate([]manifest.ScanOutcome{osvOut, trivyOut}) {
		if f.CVEID == "CVE-2024-0727" && f.PackageName == "libssl3" {
			hits = append(hits, f)
		}
	}
	require.Len(t, hits, 1)
	assert.Equal(t, []string{"osv", "trivy"}, hits[0].DetectedBy)
	assert.Equal(t, "3.0.13-1~deb12u1", hits[0].FixedVersion)
}

func TestOSVManifestScanner_OSPackagesNotQueryable_SkippedAndCountedByReason(t *testing.T) {
	m, srv := newMockOSV(t)

	noRelease := osPackagesSkippedTotal.WithLabelValues("Alpine", skipReasonNoRelease)
	rpm := osPackagesSkippedTotal.WithLabelValues("RPM", skipReasonUnsupportedDistro)
	deb := osPackagesSkippedTotal.WithLabelValues("DEB", skipReasonUnsupportedDistro)
	b1, b2, b3 := testutil.ToFloat64(noRelease), testutil.ToFloat64(rpm), testutil.ToFloat64(deb)

	sbom := []byte(`{"bomFormat":"CycloneDX","components":[
	  {"type":"library","name":"openssl","version":"3.3.1-r0","purl":"pkg:apk/alpine/openssl@3.3.1-r0"},
	  {"type":"library","name":"openssl","version":"3.0.7","purl":"pkg:rpm/redhat/openssl@3.0.7?distro=redhat-9.3"},
	  {"type":"library","name":"bash","version":"5.2","purl":"pkg:deb/kali/bash@5.2?distro=kali-2024.1"},
	  {"type":"library","name":"requests","version":"2.31.0","purl":"pkg:pypi/requests@2.31.0"}
	]}`)
	s := New(Config{APIURL: srv.URL, Timeout: 2 * time.Second})
	out, err := s.Scan(context.Background(), manifest.Manifest{SBOMBytes: sbom, ScanRunID: 7, ComponentID: 3})
	require.NoError(t, err)
	assert.Equal(t, "ok", out.Status, "a skip is best-effort, not a scan error")
	assert.Empty(t, out.Findings)
	q := m.queried()
	require.Len(t, q, 1, "only the PyPI package is queried")
	assert.Equal(t, "PyPI", q[0].Package.Ecosystem)
	assert.Equal(t, b1+1, testutil.ToFloat64(noRelease))
	assert.Equal(t, b2+1, testutil.ToFloat64(rpm))
	assert.Equal(t, b3+1, testutil.ToFloat64(deb))
}

func TestNormalizeVulnIDs_DistroAndRollupRecords_MappedToCVE(t *testing.T) {
	details := map[string]vulnDetail{
		"DEBIAN-CVE-2024-1": {Upstream: []string{"CVE-2024-1"}},
		"DSA-1-1":           {Upstream: []string{"CVE-2024-1", "DEBIAN-CVE-2024-1"}},
		"DSA-2-1":           {Upstream: []string{"CVE-2024-1", "CVE-2024-2"}},
		"USN-3-1":           {Upstream: []string{"CVE-2024-3"}},
		"GHSA-xxxx":         {},
		"ALSA-2024:1":       {Upstream: []string{"CVE-2024-4"}},
		// Covered CVE plus an advisory no per-CVE record stands for: kept.
		"DSA-6-1": {Upstream: []string{"CVE-2024-1", "DEBIAN-CVE-2024-1", "GHSA-other"}},
		// Distro-CVE entry only, covered: dropped.
		"DLA-7-1": {Upstream: []string{"DEBIAN-CVE-2024-1"}},
	}
	ids := []string{"DEBIAN-CVE-2024-1", "DSA-1-1", "DSA-2-1", "USN-3-1", "GHSA-xxxx", "ALSA-2024:1",
		"UBUNTU-CVE-2024-5",             // not hydrated: the ID itself names the CVE
		"DSA-6-1", "DLA-7-1", "USN-8-1"} // USN-8-1 not hydrated: kept
	got := normalizeVulnIDs(ids, details)
	assert.Equal(t, []normalizedVuln{
		{"DEBIAN-CVE-2024-1", "CVE-2024-1"},
		{"DSA-2-1", "DSA-2-1"}, // CVE-2024-2 not covered: kept as the roll-up
		{"USN-3-1", "CVE-2024-3"},
		{"GHSA-xxxx", "GHSA-xxxx"},
		{"ALSA-2024:1", "ALSA-2024:1"},
		{"UBUNTU-CVE-2024-5", "CVE-2024-5"},
		{"DSA-6-1", "DSA-6-1"},
		{"USN-8-1", "USN-8-1"},
	}, got)
}

func TestCachePut_FullCache_PrunesExpiredThenResets(t *testing.T) {
	s := New(Config{APIURL: "http://unused", CacheTTL: time.Hour})
	s.maxEntries = 2
	s.cache["old"] = cacheEntry{expires: time.Now().Add(-time.Minute)}
	s.cache["fresh"] = cacheEntry{expires: time.Now().Add(time.Hour)}
	s.cachePut("new", vulnDetail{ID: "new"})
	assert.Len(t, s.cache, 2)
	assert.Contains(t, s.cache, "fresh")
	assert.NotContains(t, s.cache, "old")

	s.cachePut("newer", vulnDetail{ID: "newer"})
	assert.Len(t, s.cache, 1, "nothing expired: the cache is reset instead of growing")
	assert.Contains(t, s.cache, "newer")
}

// Amortised pruning: a prune that frees less than 10% of the cap resets the
// cache, so a full cache is not rescanned on every insert.
func TestCachePut_PruneFreesLittle_ResetsCache(t *testing.T) {
	s := New(Config{APIURL: "http://unused", CacheTTL: time.Hour})
	s.maxEntries = 20
	s.cache["expired"] = cacheEntry{expires: time.Now().Add(-time.Minute)}
	for i := 0; i < 19; i++ {
		s.cache[string(rune('a'+i))] = cacheEntry{expires: time.Now().Add(time.Hour)}
	}
	s.cachePut("new", vulnDetail{ID: "new"})
	assert.Len(t, s.cache, 1)
	assert.Contains(t, s.cache, "new")
}
