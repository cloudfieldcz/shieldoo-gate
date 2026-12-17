package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/manifest"
)

const pypiSBOM = `{"bomFormat":"CycloneDX","components":[
  {"type":"library","name":"requests","version":"2.0.0","purl":"pkg:pypi/requests@2.0.0"}]}`

// flakyOSV answers querybatch with one vuln and fails /v1/vulns with status
// failStatus for the first failN calls.
func flakyOSV(t *testing.T, failN int64, failStatus int, vulnCalls *int64) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-crit"}]}]}`))
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			if n := atomic.AddInt64(vulnCalls, 1); n <= failN {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(failStatus)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       "GHSA-crit",
				"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestOSVManifestScanner_Hydrate429ThenOK_RetriesAndKeepsSeverity(t *testing.T) {
	var calls int64
	srv := flakyOSV(t, 2, http.StatusTooManyRequests, &calls)
	s := New(Config{APIURL: srv.URL, Timeout: 2 * time.Second})
	s.retryBase = time.Millisecond

	out, err := s.Scan(context.Background(), manifest.Manifest{SBOMBytes: []byte(pypiSBOM)})
	require.NoError(t, err)
	assert.Equal(t, "ok", out.Status)
	require.Len(t, out.Findings, 1)
	assert.Equal(t, scanner.SeverityCritical, out.Findings[0].Severity)
	assert.Equal(t, int64(3), atomic.LoadInt64(&calls))
}

// A record that cannot be fetched must not pass silently as INFO: the scanner
// run is marked error, the failure counted and the finding labelled.
func TestOSVManifestScanner_HydrateKeepsFailing_RunErrorAndCounted(t *testing.T) {
	var calls int64
	srv := flakyOSV(t, 1<<30, http.StatusServiceUnavailable, &calls)
	s := New(Config{APIURL: srv.URL, Timeout: 2 * time.Second})
	s.retryBase = time.Millisecond
	before := testutil.ToFloat64(hydrationFailuresTotal)

	out, err := s.Scan(context.Background(), manifest.Manifest{SBOMBytes: []byte(pypiSBOM)})
	require.NoError(t, err, "best-effort: no hard error")
	assert.Equal(t, "error", out.Status)
	require.Error(t, out.Error)
	assert.Contains(t, out.Error.Error(), "could not be fetched")
	require.Len(t, out.Findings, 1, "the vuln is still reported")
	assert.Contains(t, out.Findings[0].Summary, "severity unknown")
	assert.Equal(t, int64(hydrateMaxAttempts), atomic.LoadInt64(&calls))
	assert.Equal(t, before+1, testutil.ToFloat64(hydrationFailuresTotal))
}

func TestOSVManifestScanner_Hydrate_RespectsRateLimiter(t *testing.T) {
	var calls int64
	srv := flakyOSV(t, 0, http.StatusOK, &calls)
	// 1 token, refilled every 200ms: querybatch + hydrate need two tokens.
	s := New(Config{APIURL: srv.URL, Timeout: 2 * time.Second, RateLimit: rate.Every(200 * time.Millisecond), RateBurst: 1})
	start := time.Now()
	_, err := s.Scan(context.Background(), manifest.Manifest{SBOMBytes: []byte(pypiSBOM)})
	require.NoError(t, err)
	assert.GreaterOrEqual(t, time.Since(start), 150*time.Millisecond, "hydration waited for the limiter")
}

// n1: an OSV placeholder summary (record not fetched) must not win over the
// summary of the scanner that supplied the severity.
func TestAggregate_OSVSeverityUnknownAndTrivy_TrivySummaryWins(t *testing.T) {
	var calls int64
	srv := flakyOSV(t, 1<<30, http.StatusServiceUnavailable, &calls)
	s := New(Config{APIURL: srv.URL, Timeout: 2 * time.Second})
	s.retryBase = time.Millisecond
	osvOut, err := s.Scan(context.Background(), manifest.Manifest{SBOMBytes: []byte(pypiSBOM)})
	require.NoError(t, err)
	require.Len(t, osvOut.Findings, 1)
	osvOut.ScannerID = "osv"
	trivyOut := manifest.ScanOutcome{ScannerID: "trivy", Findings: []manifest.Finding{{
		CVEID: "GHSA-crit", PackageName: "requests", PackageVersion: "2.0.0",
		Severity: scanner.SeverityCritical, CVSSScore: 9.8, Summary: "requests: remote code execution",
	}}}
	agg := manifest.Aggregate([]manifest.ScanOutcome{osvOut, trivyOut})
	require.Len(t, agg, 1)
	assert.Equal(t, scanner.SeverityCritical, agg[0].Severity)
	assert.Equal(t, "requests: remote code execution", agg[0].Summary)
	assert.False(t, agg[0].SeverityUnknown)
}

// n4: records left unfetched because the scan was cancelled or timed out are
// not hydration failures; the run reports timeout.
func TestOSVManifestScanner_ScanDeadlineDuringHydration_TimeoutNotCounted(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-slow"}]}]}`))
		default:
			select {
			case <-release:
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	s := New(Config{APIURL: srv.URL, Timeout: 5 * time.Second})
	before := testutil.ToFloat64(hydrationFailuresTotal)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	out, _ := s.Scan(ctx, manifest.Manifest{SBOMBytes: []byte(pypiSBOM)})
	assert.Equal(t, "timeout", out.Status)
	assert.Equal(t, before, testutil.ToFloat64(hydrationFailuresTotal), "cancelled records are not hydration failures")
	require.Len(t, out.Findings, 1, "the matched vuln is still reported")
	assert.True(t, out.Findings[0].SeverityUnknown, "a timed-out record must keep the unknown-severity label")
	assert.Contains(t, out.Findings[0].Summary, "severity unknown")
	assert.Contains(t, out.Findings[0].Summary, "timed out")
}

func TestFetchVuln_OversizedResponse_PermanentFailure(t *testing.T) {
	var calls int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		_, _ = w.Write([]byte(`{"id":"GHSA-big","summary":"`))
		_, _ = w.Write([]byte(strings.Repeat("x", maxVulnResponseBytes)))
		_, _ = w.Write([]byte(`"}`))
	}))
	t.Cleanup(srv.Close)
	s := New(Config{APIURL: srv.URL, Timeout: 5 * time.Second})
	s.retryBase = time.Millisecond
	_, ok := s.hydrateDetail(context.Background(), "GHSA-big")
	assert.False(t, ok)
	assert.Equal(t, int64(1), atomic.LoadInt64(&calls), "an oversized record is not retried")
}

func TestQueryBatch_OversizedResponse_Error(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"`))
		_, _ = w.Write([]byte(strings.Repeat("x", maxBatchResponseBytes)))
		_, _ = w.Write([]byte(`"}]}]}`))
	}))
	t.Cleanup(srv.Close)
	s := New(Config{APIURL: srv.URL, Timeout: 10 * time.Second})
	_, err := s.queryBatch(context.Background(), []batchQuery{{Package: batchPackage{Name: "x", Ecosystem: "PyPI"}, Version: "1"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "exceeds")
}
