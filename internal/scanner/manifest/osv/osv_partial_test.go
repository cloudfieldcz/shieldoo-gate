package osv

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/manifest"
)

const twoPkgSBOM = `{"bomFormat":"CycloneDX","components":[
  {"type":"library","name":"requests","version":"2.0.0","purl":"pkg:pypi/requests@2.0.0"},
  {"type":"library","name":"flask","version":"1.0.0","purl":"pkg:pypi/flask@1.0.0"}]}`

// One chunk's rate-limiter wait fails (the token would only come after the scan
// deadline). That used to abort the errgroup, cancel the sibling chunk and drop
// every finding; the outcome must now be "error" with the finished chunk's
// findings kept.
func TestOSVManifestScanner_ChunkLimiterFails_KeepsFinishedChunkFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-crit"}]}]}`))
	}))
	t.Cleanup(srv.Close)
	s := New(Config{APIURL: srv.URL, Timeout: 5 * time.Second, ChunkSize: 1})
	// One token, the next only in an hour: the second chunk's Wait fails at once.
	s.limiter = rate.NewLimiter(rate.Every(time.Hour), 1)
	s.cachePut("GHSA-crit", vulnDetail{ID: "GHSA-crit", Summary: "cached"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := s.Scan(ctx, manifest.Manifest{SBOMBytes: []byte(twoPkgSBOM)})
	require.NoError(t, err)
	assert.Equal(t, "error", out.Status, "a chunk that never ran makes the outcome partial")
	require.Error(t, out.Error)
	require.Len(t, out.Findings, 1, "the chunk that finished keeps its finding")
	assert.False(t, out.FindingsComplete, "a chunk was never queried: the finding set is partial")
}

// Every chunk was queried, only a record fetch failed permanently (404): the
// outcome is "error" but the finding set is complete.
func TestOSVManifestScanner_HydrationOnlyFailure_FindingsComplete(t *testing.T) {
	var calls int64
	srv := flakyOSV(t, 1<<30, http.StatusNotFound, &calls)
	t.Cleanup(srv.Close)
	s := New(Config{APIURL: srv.URL, Timeout: 5 * time.Second})
	s.retryBase = time.Millisecond
	out, err := s.Scan(context.Background(), manifest.Manifest{SBOMBytes: []byte(pypiSBOM)})
	require.NoError(t, err)
	assert.Equal(t, "error", out.Status)
	require.Len(t, out.Findings, 1)
	assert.True(t, out.FindingsComplete, "only details are missing, not findings")
}
