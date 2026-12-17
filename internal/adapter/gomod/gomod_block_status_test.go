package gomod_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/gomod"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

type verdictScanner struct{ verdict scanner.Verdict }

func (s verdictScanner) Name() string                             { return "guarddog" }
func (s verdictScanner) Version() string                          { return "test" }
func (s verdictScanner) SupportedEcosystems() []scanner.Ecosystem { return []scanner.Ecosystem{scanner.EcosystemGo} }
func (s verdictScanner) HealthCheck(context.Context) error        { return nil }
func (s verdictScanner) Scan(context.Context, scanner.Artifact) (scanner.ScanResult, error) {
	return scanner.ScanResult{ScannerID: "guarddog", Verdict: s.verdict, Confidence: 1,
		Findings: []scanner.Finding{{Severity: scanner.SeverityHigh, Description: "bad"}}}, nil
}

// A blocked module answers 403, never 404/410: with GOPROXY=gate,direct the
// go command falls through to the next entry on 404 and 410, which would
// fetch the blocked module straight from the origin.
func TestGoModAdapter_FreshScanBlockAndQuarantine_Returns403(t *testing.T) {
	for _, v := range []scanner.Verdict{scanner.VerdictMalicious, scanner.VerdictSuspicious} {
		t.Run(string(v), func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("PK\x03\x04dummy-zip"))
			}))
			t.Cleanup(upstream.Close)
			db, err := config.InitDB(config.SQLiteMemoryConfig())
			require.NoError(t, err)
			t.Cleanup(func() { db.Close() })
			cacheStore, err := local.NewLocalCacheStore(t.TempDir(), 10)
			require.NoError(t, err)
			eng := policy.NewEngine(policy.EngineConfig{
				BlockIfVerdict: scanner.VerdictMalicious, QuarantineIfVerdict: scanner.VerdictSuspicious,
				MinimumConfidence: 0.7, Mode: policy.PolicyModeStrict,
			}, db)
			a := gomod.NewGoModAdapter(db, cacheStore, scanner.NewEngine([]scanner.Scanner{verdictScanner{v}}, time.Second, 0), eng,
				config.UpstreamSet{Default: upstream.URL})

			w := httptest.NewRecorder()
			a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/example.com/m/@v/v1.0.0.zip", nil))
			assert.Equal(t, http.StatusForbidden, w.Code)
		})
	}
}
