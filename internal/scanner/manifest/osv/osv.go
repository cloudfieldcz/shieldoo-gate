// Package osv implements a ManifestScanner backed by the OSV.dev /v1/querybatch API.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/manifest"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"
)

// chunkConcurrency caps how many OSV /querybatch chunks fly in parallel. The
// rate limiter still throttles overall, but chunk-level fan-out converts the
// sequential O(N_chunks) latency to ~O(N_chunks / chunkConcurrency).
const chunkConcurrency = 4

// hydrateConcurrency caps parallel /v1/vulns/{id} fetches per scanner,
// across chunks and concurrent scans. OS packages routinely match tens of
// advisories each, so an image SBOM can need hundreds of hydrations on a
// cold cache.
const hydrateConcurrency = 8

// hydrateMaxAttempts bounds the fetches of one /v1/vulns/{id} record. 429,
// 5xx and transport errors are retried with exponential backoff (honouring
// Retry-After up to hydrateMaxBackoff).
const (
	// maxVulnResponseBytes caps one /v1/vulns/{id} body. The largest real
	// records (kernel CVEs listing every affected release) stay well below.
	maxVulnResponseBytes = 8 << 20
	// maxBatchResponseBytes caps one /v1/querybatch body (IDs + modified
	// only: 1000 queries x ~60 IDs x ~70 bytes is about 4 MiB).
	maxBatchResponseBytes = 32 << 20

	hydrateMaxAttempts = 4
	hydrateRetryBase   = 250 * time.Millisecond
	hydrateMaxBackoff  = 5 * time.Second
)

// hydrationFailuresTotal counts OSV records that could not be fetched after
// retries. Their findings carry severity INFO (unknown) and the scanner run
// is marked error, so the gap is visible in scanner_status.
var hydrationFailuresTotal = promauto.NewCounter(prometheus.CounterOpts{
	Name: "shieldoo_gate_osv_hydration_failures_total",
	Help: "OSV vulnerability records that could not be fetched after retries (finding severity unknown).",
})

// maxCacheEntries bounds the hydration cache. When a write finds the cache
// full, expired entries are pruned; if it is still full, it is reset.
const maxCacheEntries = 50000

// Skip reasons for osPackagesSkippedTotal (a fixed, bounded label set).
const (
	skipReasonNoRelease         = "no_release"
	skipReasonUnsupportedDistro = "unsupported_distro"
)

// osPackagesSkippedTotal counts OS packages the scanner did not query. OSV
// only matches release-qualified OS ecosystems, so querying the bare
// ecosystem would silently return nothing; the skip is made visible here
// instead. reason=no_release: a supported distro, but the SBOM carries no
// usable release. reason=unsupported_distro: a distribution OSV has no
// queryable ecosystem for (Red Hat, CentOS, Fedora, Amazon Linux, SUSE,
// Debian/Alpine derivatives); no SBOM data fixes that.
var osPackagesSkippedTotal = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Name: "shieldoo_gate_osv_os_packages_skipped_total",
		Help: "OS packages not queried on OSV, by base ecosystem and reason (no_release | unsupported_distro).",
	},
	[]string{"ecosystem", "reason"},
)

// OSVManifestScanner queries the OSV /v1/querybatch endpoint for vulnerabilities.
type OSVManifestScanner struct {
	apiURL    string
	client    *http.Client
	chunkSize int
	limiter   *rate.Limiter
	cacheMu   sync.Mutex
	cache     map[string]cacheEntry
	cacheTTL  time.Duration
	// maxEntries bounds cache; maxCacheEntries outside tests.
	maxEntries int
	// hydrateSem bounds concurrent /v1/vulns/{id} fetches per scanner.
	hydrateSem chan struct{}
	// retryBase is the first hydration backoff; hydrateRetryBase outside tests.
	retryBase time.Duration
}

// cacheEntry holds a hydrated /v1/vulns/{id} response for cacheTTL.
// hydrate looks the entry up by vulnID and returns the cached vulnDetail
// when present and unexpired; on miss it fetches and writes the entry
// back under cacheMu. The per-package "fixed version" is recomputed
// from the cached detail (cheap, depends on pkgName/ecosystem) instead
// of being cached separately.
type cacheEntry struct {
	detail  vulnDetail
	expires time.Time
}

// Config holds runtime configuration for the OSV manifest scanner.
type Config struct {
	APIURL    string
	Timeout   time.Duration
	ChunkSize int           // default 1000
	RateLimit rate.Limit    // requests/sec; 0 = unlimited
	RateBurst int           // burst; default 5
	CacheTTL  time.Duration // default 1h
}

// New constructs an OSVManifestScanner.
func New(cfg Config) *OSVManifestScanner {
	if cfg.APIURL == "" {
		cfg.APIURL = "https://api.osv.dev"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.ChunkSize <= 0 || cfg.ChunkSize > 1000 {
		cfg.ChunkSize = 1000
	}
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = time.Hour
	}
	var l *rate.Limiter
	if cfg.RateLimit > 0 {
		burst := cfg.RateBurst
		if burst <= 0 {
			burst = 5
		}
		l = rate.NewLimiter(cfg.RateLimit, burst)
	}
	return &OSVManifestScanner{
		apiURL:    cfg.APIURL,
		client:    &http.Client{Timeout: cfg.Timeout},
		chunkSize: cfg.ChunkSize,
		limiter:   l,
		cache:     make(map[string]cacheEntry),
		cacheTTL:  cfg.CacheTTL,

		maxEntries: maxCacheEntries,
		hydrateSem: make(chan struct{}, hydrateConcurrency),
		retryBase:  hydrateRetryBase,
	}
}

// Name returns the canonical scanner identifier.
func (s *OSVManifestScanner) Name() string { return "osv" }

// Version returns the scanner version string.
func (s *OSVManifestScanner) Version() string { return "1.0" }

// HealthCheck pings the OSV API base URL.
func (s *OSVManifestScanner) HealthCheck(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.apiURL+"/", nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// querybatch request/response shape.
type batchReq struct {
	Queries []batchQuery `json:"queries"`
}
type batchQuery struct {
	Package batchPackage `json:"package"`
	Version string       `json:"version"`
}
type batchPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}
type batchResp struct {
	Results []batchResult `json:"results"`
}

// batchResult decodes only the vuln IDs: querybatch returns id + modified, and
// severity comes from the /v1/vulns/{id} hydration. Fields not declared here are
// ignored, so an upstream that adds objects (e.g. database_specific) cannot break
// decoding of the whole chunk.
type batchResult struct {
	Vulns []struct {
		ID string `json:"id"`
	} `json:"vulns,omitempty"`
}

// osvSeverity is one entry of the OSV severity[] array. Score is a CVSS vector
// string for CVSS_V2/V3/V4, a label for "Ubuntu", and in some feeds a plain
// number (as a string or a JSON number). It stays raw so that an out-of-range
// JSON number (1e999) cannot fail decoding of the whole record.
type osvSeverity struct {
	Type  string          `json:"type"`
	Score json.RawMessage `json:"score"`
}

// vulnDetail is the response shape for /v1/vulns/{id}; we hydrate severity here.
// DatabaseSpecific stays raw: its shape differs per source database, and a
// strict type would make one odd record fail the whole hydration.
type vulnDetail struct {
	ID               string          `json:"id"`
	Summary          string          `json:"summary"`
	Upstream         []string        `json:"upstream,omitempty"`
	Severity         []osvSeverity   `json:"severity"`
	DatabaseSpecific json.RawMessage `json:"database_specific,omitempty"`
	Affected         []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced string `json:"introduced,omitempty"`
				Fixed      string `json:"fixed,omitempty"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// Scan implements ManifestScanner.
func (s *OSVManifestScanner) Scan(ctx context.Context, m manifest.Manifest) (manifest.ScanOutcome, error) {
	start := time.Now()
	out := manifest.ScanOutcome{
		ScannerID:      s.Name(),
		ScannerVersion: s.Version(),
	}
	if len(m.SBOMBytes) == 0 {
		out.Status = "ok"
		out.Duration = time.Since(start)
		return out, nil
	}
	components, err := manifest.ParseCycloneDXComponents(m.SBOMBytes)
	if err != nil {
		out.Status = "error"
		out.Duration = time.Since(start)
		return out, err
	}
	if len(components) == 0 {
		out.Status = "ok"
		out.Duration = time.Since(start)
		return out, nil
	}

	queries := make([]batchQuery, 0, len(components))
	indexToComp := make([]manifest.CycloneDXComponent, 0, len(components))
	type skipKey struct{ eco, reason string }
	skippedOS := map[skipKey]int{}
	for _, c := range components {
		if c.OSVEcosystem == "" {
			if manifest.IsOSEcosystem(c.Ecosystem) {
				reason := skipReasonNoRelease
				if manifest.IsUnsupportedOSEcosystem(c.Ecosystem) {
					reason = skipReasonUnsupportedDistro
				}
				skippedOS[skipKey{c.Ecosystem, reason}]++
			}
			continue
		}
		queries = append(queries, batchQuery{
			Package: batchPackage{Name: c.OSVName, Ecosystem: c.OSVEcosystem},
			Version: c.OSVVersion,
		})
		indexToComp = append(indexToComp, c)
	}
	if len(skippedOS) > 0 {
		ev := log.Info().Int64("scan_run_id", m.ScanRunID).Int64("component_id", m.ComponentID)
		total := 0
		for k, n := range skippedOS {
			osPackagesSkippedTotal.WithLabelValues(k.eco, k.reason).Add(float64(n))
			ev = ev.Int(k.eco+"/"+k.reason, n)
			total += n
		}
		ev.Int("skipped_os_packages", total).
			Msg("osv: OS packages not checked by OSV (no distribution release in the SBOM, or a distribution OSV does not cover)")
	}
	if len(queries) == 0 {
		out.Status = "ok"
		out.Duration = time.Since(start)
		return out, nil
	}

	// Chunk queries and process them in parallel (bounded by chunkConcurrency).
	// The rate limiter still gates each chunk's HTTP call, providing the
	// burst-budget enforcement upstream of fan-out.
	type chunk struct {
		queries []batchQuery
		comps   []manifest.CycloneDXComponent
	}
	chunks := make([]chunk, 0, (len(queries)/s.chunkSize)+1)
	for chunkStart := 0; chunkStart < len(queries); chunkStart += s.chunkSize {
		chunkEnd := chunkStart + s.chunkSize
		if chunkEnd > len(queries) {
			chunkEnd = len(queries)
		}
		chunks = append(chunks, chunk{
			queries: queries[chunkStart:chunkEnd],
			comps:   indexToComp[chunkStart:chunkEnd],
		})
	}

	var (
		findingsMu  sync.Mutex
		allFindings = make([]manifest.Finding, 0, 16)
		// firstErr captures the first non-context error so callers can decide
		// whether to mark the run as partial. We continue draining other chunks
		// to maximise findings (fail-open semantics).
		firstErrMu sync.Mutex
		firstErr   error
		// hydrateFailed counts records that stayed unfetched after retries.
		hydrateFailedMu sync.Mutex
		hydrateFailed   int
		// cutOffRecords counts records left unfetched because the scan
		// context ended.
		cutOffMu      sync.Mutex
		cutOffRecords int
	)

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(chunkConcurrency)
	for _, ck := range chunks {
		ck := ck // pin loop var
		g.Go(func() error {
			if s.limiter != nil {
				if err := s.limiter.Wait(gctx); err != nil {
					// Cancelled, or the token would only come after the
					// deadline. Record it and let siblings finish: returning
					// the error would cancel gctx and drop their findings.
					firstErrMu.Lock()
					if firstErr == nil {
						firstErr = fmt.Errorf("osv: rate limiter: %w", err)
					}
					firstErrMu.Unlock()
					return nil
				}
			}
			results, err := s.queryBatch(gctx, ck.queries)
			if err != nil {
				firstErrMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				firstErrMu.Unlock()
				return nil // fail-open — let siblings keep going
			}
			// Hydrate every distinct vuln ID of the chunk once, in parallel.
			ids := make([]string, 0, len(results))
			seenIDs := map[string]bool{}
			for _, res := range results {
				for _, v := range res.Vulns {
					if !seenIDs[v.ID] {
						seenIDs[v.ID] = true
						ids = append(ids, v.ID)
					}
				}
			}
			details := make(map[string]vulnDetail, len(ids))
			failed := map[string]bool{}
			var (
				detailsMu sync.Mutex
				hwg       sync.WaitGroup
			)
			for _, id := range ids {
				id := id
				hwg.Add(1)
				go func() {
					defer hwg.Done()
					d, ok := s.hydrateDetail(gctx, id)
					detailsMu.Lock()
					details[id] = d
					if !ok {
						failed[id] = true
					}
					detailsMu.Unlock()
				}()
			}
			hwg.Wait()
			// Records left unfetched by a cancelled or timed-out scan are not
			// hydration failures (the run reports the timeout and the counter
			// stays untouched), but their findings keep the unknown-severity
			// label and are logged, so they never pass as plain INFO.
			cutOff := gctx.Err() != nil
			if cutOff && len(failed) > 0 {
				cutOffMu.Lock()
				cutOffRecords += len(failed)
				cutOffMu.Unlock()
			}
			if n := len(failed); n > 0 && !cutOff {
				hydrationFailuresTotal.Add(float64(n))
				hydrateFailedMu.Lock()
				hydrateFailed += n
				hydrateFailedMu.Unlock()
			}

			local := make([]manifest.Finding, 0, len(results))
			for i, res := range results {
				if i >= len(ck.comps) {
					break
				}
				c := ck.comps[i]
				vulnIDs := make([]string, 0, len(res.Vulns))
				for _, v := range res.Vulns {
					vulnIDs = append(vulnIDs, v.ID)
				}
				for _, nv := range normalizeVulnIDs(vulnIDs, details) {
					detail := details[nv.osvID]
					severity, score := severityFromOSV(detail)
					unknown := failed[nv.osvID]
					if unknown {
						detail.Summary = SummaryRecordUnfetched
						if cutOff {
							detail.Summary = SummaryRecordTimedOut
						}
					}
					local = append(local, manifest.Finding{
						CVEID:           nv.findingID,
						PackageName:     c.Name,
						PackageVersion:  c.Version,
						Ecosystem:       c.Ecosystem,
						Severity:        severity,
						CVSSScore:       score,
						FixedVersion:    firstFixedVersion(detail, c.OSVName, c.OSVEcosystem),
						Summary:         detail.Summary,
						URL:             "https://osv.dev/vulnerability/" + nv.osvID,
						SeverityUnknown: unknown,
					})
				}
			}
			if len(local) > 0 {
				findingsMu.Lock()
				allFindings = append(allFindings, local...)
				findingsMu.Unlock()
			}
			return nil
		})
	}
	// No goroutine returns an error: querybatch and rate-limiter failures go to
	// firstErr so one failed chunk never cancels its siblings.
	_ = g.Wait()
	if err := ctx.Err(); err != nil {
		// Cancelled or timed out mid-scan: report it as such (findings so far
		// are kept), not as an OSV error or hydration failure.
		if cutOffRecords > 0 {
			log.Warn().Int64("scan_run_id", m.ScanRunID).Int64("component_id", m.ComponentID).
				Int("records", cutOffRecords).Str("status", ctxStatus(ctx)).
				Msg("osv: scan ended before vulnerability records were fetched; findings have unknown severity")
		}
		out.Status = ctxStatus(ctx)
		out.Error = err
		out.Findings = allFindings
		out.Duration = time.Since(start)
		return out, nil
	}
	chunkFailed := firstErr != nil
	if chunkFailed {
		// A chunk failed (querybatch or rate limiter): the outcome is partial.
		log.Warn().Err(firstErr).Int64("scan_run_id", m.ScanRunID).Int64("component_id", m.ComponentID).
			Int("findings_kept", len(allFindings)).Int("chunks", len(chunks)).
			Msg("osv: not every chunk was queried; findings are partial")
	}
	if firstErr == nil && hydrateFailed > 0 {
		// Never under-report silently: findings without their record carry
		// severity INFO (unknown), so the run is flagged instead of "ok".
		firstErr = fmt.Errorf("osv: %d vulnerability records could not be fetched after %d attempts; their findings have unknown severity (INFO)", hydrateFailed, hydrateMaxAttempts)
		log.Warn().Int64("scan_run_id", m.ScanRunID).Int64("component_id", m.ComponentID).
			Int("records", hydrateFailed).Msg("osv: vulnerability records could not be fetched; findings have unknown severity")
	}
	if firstErr != nil {
		out.Status = "error"
		out.Error = firstErr
		// Every chunk was queried and only record details are missing: the
		// finding set is complete, so a finding absent now really is gone.
		out.FindingsComplete = !chunkFailed
	}
	out.Findings = allFindings
	if out.Status == "" {
		out.Status = "ok"
	}
	out.Duration = time.Since(start)
	return out, nil
}

func (s *OSVManifestScanner) queryBatch(ctx context.Context, qs []batchQuery) ([]batchResult, error) {
	req := batchReq{Queries: qs}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.apiURL+"/v1/querybatch", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("osv: querybatch %d: %s", resp.StatusCode, string(respBody))
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxBatchResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBatchResponseBytes {
		return nil, fmt.Errorf("osv: querybatch response exceeds %d bytes", maxBatchResponseBytes)
	}
	var br batchResp
	if err := json.Unmarshal(body, &br); err != nil {
		return nil, err
	}
	return br.Results, nil
}

// hydrate fetches /v1/vulns/{id} and extracts severity + first fixed
// version for the supplied package. Cached for cacheTTL — a per-vuln
// cache is the dominant network-IO win on image SBOMs, which routinely
// match the same CVE across dozens of OS-layer components (e.g. one
// openssl CVE matched against ten language bindings).
func (s *OSVManifestScanner) hydrate(ctx context.Context, vulnID, pkgName, ecosystem string) (vulnDetail, string) {
	d, _ := s.hydrateDetail(ctx, vulnID)
	return d, firstFixedVersion(d, pkgName, ecosystem)
}

// hydrateDetail returns the /v1/vulns/{id} record, from the cache when fresh.
// Fetches share the scanner's rate limiter and concurrency bound, and 429,
// 5xx and transport errors are retried. ok is false when the record could not
// be fetched; the returned record then carries only the ID.
func (s *OSVManifestScanner) hydrateDetail(ctx context.Context, vulnID string) (vulnDetail, bool) {
	s.cacheMu.Lock()
	if e, ok := s.cache[vulnID]; ok && time.Now().Before(e.expires) {
		cached := e.detail
		s.cacheMu.Unlock()
		return cached, true
	}
	s.cacheMu.Unlock()

	select {
	case s.hydrateSem <- struct{}{}:
	case <-ctx.Done():
		return vulnDetail{ID: vulnID}, false
	}
	defer func() { <-s.hydrateSem }()

	backoff := s.retryBase
	for attempt := 1; ; attempt++ {
		d, retryAfter, err := s.fetchVuln(ctx, vulnID)
		if err == nil {
			s.cachePut(vulnID, d)
			return d, true
		}
		if attempt >= hydrateMaxAttempts || ctx.Err() != nil || retryAfter < 0 {
			log.Debug().Err(err).Str("vuln_id", vulnID).Int("attempts", attempt).Msg("osv: hydration failed")
			return vulnDetail{ID: vulnID}, false
		}
		wait := backoff
		if retryAfter > wait {
			wait = retryAfter
		}
		if wait > hydrateMaxBackoff {
			wait = hydrateMaxBackoff
		}
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return vulnDetail{ID: vulnID}, false
		}
		backoff *= 2
	}
}

// fetchVuln performs one GET /v1/vulns/{id}. On error, retryAfter is the
// server's Retry-After (0 when absent) for retryable failures (429, 5xx,
// transport, decode) and -1 for permanent ones (other 4xx).
func (s *OSVManifestScanner) fetchVuln(ctx context.Context, vulnID string) (vulnDetail, time.Duration, error) {
	if s.limiter != nil {
		if err := s.limiter.Wait(ctx); err != nil {
			return vulnDetail{}, -1, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.apiURL+"/v1/vulns/"+vulnID, nil)
	if err != nil {
		return vulnDetail{}, -1, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return vulnDetail{}, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		err := fmt.Errorf("osv: vulns/%s: status %d", vulnID, resp.StatusCode)
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			var ra time.Duration
			if secs, perr := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); perr == nil && secs > 0 {
				ra = time.Duration(secs) * time.Second
			}
			return vulnDetail{}, ra, err
		}
		return vulnDetail{}, -1, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxVulnResponseBytes+1))
	if err != nil {
		return vulnDetail{}, 0, err
	}
	if len(body) > maxVulnResponseBytes {
		return vulnDetail{}, -1, fmt.Errorf("osv: vulns/%s: response exceeds %d bytes", vulnID, maxVulnResponseBytes)
	}
	var d vulnDetail
	if err := json.Unmarshal(body, &d); err != nil {
		return vulnDetail{}, 0, err
	}
	return d, 0, nil
}

// Placeholder summaries of findings whose OSV record could not be fetched
// (manifest.Finding.SeverityUnknown). Both start with manifest.UnknownSeverityPrefix.
const (
	SummaryRecordUnfetched = manifest.UnknownSeverityPrefix + " the OSV record could not be fetched"
	SummaryRecordTimedOut  = manifest.UnknownSeverityPrefix + " the OSV record fetch timed out (scan cancelled or timed out)"
)

// ctxStatus maps a done scan context to the ScanOutcome status vocabulary.
func ctxStatus(ctx context.Context) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "timeout"
	}
	return "error"
}

// cachePut stores a hydrated record. The cache is bounded by maxCacheEntries:
// a write into a full cache first prunes expired entries and, if that leaves
// the cache above 90% of the cap, resets the map (a cold cache only costs
// refetches). Either way at least 10% of the cap is free afterwards, so the
// O(n) prune runs at most once per maxEntries/10 inserts.
func (s *OSVManifestScanner) cachePut(vulnID string, d vulnDetail) {
	now := time.Now()
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if len(s.cache) >= s.maxEntries {
		for k, e := range s.cache {
			if !now.Before(e.expires) {
				delete(s.cache, k)
			}
		}
		// Amortised: a prune must free at least 10% of the cap, otherwise the
		// next puts would rescan the whole map under the lock each time.
		if len(s.cache) > s.maxEntries*9/10 {
			s.cache = make(map[string]cacheEntry)
		}
	}
	s.cache[vulnID] = cacheEntry{detail: d, expires: now.Add(s.cacheTTL)}
}

func firstFixedVersion(d vulnDetail, pkgName, ecosystem string) string {
	for _, a := range d.Affected {
		if a.Package.Name != pkgName {
			continue
		}
		if ecosystem != "" && a.Package.Ecosystem != ecosystem {
			continue
		}
		for _, r := range a.Ranges {
			for _, ev := range r.Events {
				if ev.Fixed != "" {
					return ev.Fixed
				}
			}
		}
	}
	return ""
}

// severityFromOSV derives a finding's severity and CVSS score from an OSV record.
// Sources, highest wins:
//   - severity[] CVSS_V3 / CVSS_V4 vectors, scored per the FIRST specification
//     (manifest.ScoreFromCVSSVector);
//   - severity[] plain numeric scores ("8.1" or 8.1);
//   - severity[] "Ubuntu" priority labels;
//   - database_specific.severity labels (GHSA LOW/MODERATE/HIGH/CRITICAL).
//
// The returned score is the highest computed or numeric CVSS score (0 when only
// labels are available); the severity is the higher of that score's band and
// the labels. CVSS v2 vectors and malformed vectors contribute nothing.
func severityFromOSV(d vulnDetail) (scanner.Severity, float64) {
	maxScore := 0.0
	labelSev := scanner.SeverityInfo
	for _, s := range d.Severity {
		raw := strings.TrimSpace(string(s.Score))
		if raw == "" || raw == "null" {
			continue
		}
		if raw[0] != '"' {
			// JSON number.
			if score, ok := validScore(raw); ok {
				maxScore = math.Max(maxScore, score)
			} else {
				log.Debug().Str("vuln_id", d.ID).Str("score", raw).Msg("osv: ignoring out-of-range numeric severity score")
			}
			continue
		}
		var v string
		if json.Unmarshal(s.Score, &v) != nil {
			continue
		}
		v = strings.TrimSpace(v)
		switch {
		case strings.HasPrefix(v, "CVSS:"):
			if score, err := manifest.ScoreFromCVSSVector(v); err == nil {
				maxScore = math.Max(maxScore, score)
			} else {
				log.Debug().Err(err).Str("vuln_id", d.ID).Str("type", s.Type).Msg("osv: ignoring unscorable CVSS vector")
			}
		case strings.EqualFold(s.Type, "Ubuntu"):
			labelSev = manifest.MaxSeverity(labelSev, manifest.SeverityFromString(v))
		default:
			if _, err := strconv.ParseFloat(v, 64); err != nil && !errors.Is(err, strconv.ErrRange) {
				// Not a number at all, e.g. a CVSS v2 vector: nothing to score.
				log.Debug().Str("vuln_id", d.ID).Str("type", s.Type).Msg("osv: ignoring unsupported severity entry")
				continue
			}
			if score, ok := validScore(v); ok {
				maxScore = math.Max(maxScore, score)
			} else {
				log.Debug().Str("vuln_id", d.ID).Str("score", v).Msg("osv: ignoring out-of-range numeric severity score")
			}
		}
	}
	if len(d.DatabaseSpecific) > 0 {
		var ds struct {
			Severity json.RawMessage `json:"severity"`
		}
		var label string
		if json.Unmarshal(d.DatabaseSpecific, &ds) == nil && json.Unmarshal(ds.Severity, &label) == nil {
			labelSev = manifest.MaxSeverity(labelSev, manifest.SeverityFromString(label))
		}
	}
	return manifest.MaxSeverity(manifest.SeverityFromCVSS(maxScore), labelSev), maxScore
}

// validScore parses a numeric CVSS score and accepts it only when it is finite
// and within 0..10, so NaN, ±Inf and overflow ("1e999") can never poison the
// maximum or reach JSON encoding of findings.
func validScore(s string) (float64, bool) {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 10 {
		return 0, false
	}
	return f, true
}
