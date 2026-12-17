// Package versiondiff implements the AI-driven version-diff scanner. It compares
// new artifacts against a previously cached version of the same package by
// sending both archive paths to the Python scanner-bridge over gRPC. Extraction
// and LLM analysis happen in the bridge; the Go side handles allowlist guards,
// idempotency lookup, SHA256 verification, verdict mapping (MALICIOUS →
// SUSPICIOUS downgrade, MinConfidence downgrade with audit_log), per-package
// rate limiting, and a consecutive-failure circuit breaker.
package versiondiff

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"golang.org/x/sync/singleflight"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	pb "github.com/cloudfieldcz/shieldoo-gate/internal/scanner/guarddog/proto"
)

var _ scanner.Scanner = (*VersionDiffScanner)(nil)

const (
	scannerName    = "version-diff"
	scannerVersion = "2.0.0"

	defaultMinConfidence           float32 = 0.6
	defaultPerPackageRateLimit             = 10
	defaultCircuitBreakerThreshold         = 5
	defaultCircuitBreakerCooldown          = 60 * time.Second
	defaultScannerTimeout                  = 55 * time.Second
	// persistTimeout bounds the idempotency-row INSERT, which runs detached
	// from the caller's context (see recordVerdict).
	persistTimeout = 5 * time.Second
)

type VersionDiffScanner struct {
	db     *config.GateDB
	cache  cache.CacheStore
	cfg    config.VersionDiffConfig
	client pb.ScannerBridgeClient
	closer func() error

	rateLimiter *packageRateLimiter
	breaker     *consecutiveFailureBreaker
	// flightGroup coalesces concurrent scans of the same (artifact_id, prev_id)
	// pair so a CI burst of 32 parallel requests hits the LLM once, not 32×.
	// The first scan's result is shared with the followers.
	flightGroup singleflight.Group

	// beforeFlight is a test seam invoked after the idempotency-cache miss and
	// just before entering flightGroup.Do. nil in production.
	beforeFlight func()
	// afterBridge is a test seam invoked inside the flight right after the
	// bridge call succeeded, before the verdict is recorded. nil in production.
	afterBridge func()
}

func NewVersionDiffScanner(db *config.GateDB, cs cache.CacheStore, cfg config.VersionDiffConfig) (*VersionDiffScanner, error) {
	if db == nil {
		return nil, fmt.Errorf("version-diff scanner: db is nil")
	}
	if cs == nil {
		return nil, fmt.Errorf("version-diff scanner: cache store is nil")
	}
	if cfg.BridgeSocket == "" {
		return nil, fmt.Errorf("version-diff scanner: bridge_socket is required when scanner is enabled")
	}

	client, closer, err := dialBridge(cfg.BridgeSocket)
	if err != nil {
		return nil, err
	}

	rateN := cfg.PerPackageRateLimit
	if rateN == 0 {
		rateN = defaultPerPackageRateLimit
	}
	bThreshold := cfg.CircuitBreakerThreshold
	if bThreshold == 0 {
		bThreshold = defaultCircuitBreakerThreshold
	}

	s := &VersionDiffScanner{
		db:          db,
		cache:       cs,
		cfg:         cfg,
		client:      client,
		closer:      closer,
		rateLimiter: newPackageRateLimiter(rateN),
		breaker:     newConsecutiveFailureBreaker(bThreshold, defaultCircuitBreakerCooldown),
	}

	return s, nil
}

func (s *VersionDiffScanner) Close() error {
	if s.closer != nil {
		return s.closer()
	}
	return nil
}

func (s *VersionDiffScanner) Name() string    { return scannerName }
func (s *VersionDiffScanner) Version() string { return scannerVersion }

// EnrichmentClass marks version-diff as an enrichment scanner: its failures are
// artifact-specific (one package's diff is anomalous/oversized/uncacheable) or
// transient-backend, never a signal that the scanner is unhealthy for ALL
// traffic. The engine therefore does NOT gate it behind a scanner-wide circuit
// breaker — a burst of per-artifact failures must not fast-fail unrelated,
// healthy artifacts as overload. version-diff protects its own LLM backend via
// the internal consecutive-failure breaker (step 8) and still fails closed PER
// ARTIFACT when required. See ADR-013.
func (s *VersionDiffScanner) EnrichmentClass() bool { return true }

func (s *VersionDiffScanner) SupportedEcosystems() []scanner.Ecosystem {
	return []scanner.Ecosystem{
		scanner.EcosystemPyPI,
		scanner.EcosystemNPM,
		scanner.EcosystemNuGet,
		scanner.EcosystemMaven,
		scanner.EcosystemRubyGems,
	}
}

func (s *VersionDiffScanner) HealthCheck(ctx context.Context) error {
	var n int
	if err := s.db.GetContext(ctx, &n, "SELECT 1"); err != nil {
		return fmt.Errorf("version-diff scanner: db: %w", err)
	}
	resp, err := s.client.HealthCheck(ctx, &pb.HealthRequest{})
	if err != nil {
		return fmt.Errorf("version-diff scanner: bridge: %w", err)
	}
	if !resp.Healthy {
		return fmt.Errorf("version-diff scanner: bridge reports unhealthy")
	}
	return nil
}

// mavenPreviousCandidates bounds how many earlier rows of a Maven package
// lookupPrevious inspects for files of the same kind.
const mavenPreviousCandidates = 50

// previousCandidate is an earlier artifact of the same package that can serve
// as the diff baseline.
type previousCandidate struct {
	id, sha, version string
}

// lookupPrevious returns the earlier CLEAN/SUSPICIOUS artifacts of the same
// package to diff against, newest first, or sql.ErrNoRows when there is none.
// It reads only the database: the baseline blob is fetched later, on the real
// diff path (after the idempotency cache, the size guard), so an object-store
// download is not paid for a scan that never diffs.
//
// A Maven package has several files per version (main jar, -sources.jar,
// -javadoc.jar, natives), each with its own artifact ID (#411). Diffing a
// -sources.jar against the main jar is meaningless and invites false
// positives, so for Maven only earlier files of the same kind (classifier +
// extension, model.MavenID.FileKind) qualify, up to mavenPreviousCandidates of
// them; the diff path uses the newest one whose blob is still cached. Legacy
// GAV IDs without a filename have no known kind and are never a baseline.
// Other ecosystems get the single newest row.
//
// Rows match on artifact.StoredEcosystem(), so the baseline always comes from
// the same upstream index as the new artifact.
func (s *VersionDiffScanner) lookupPrevious(ctx context.Context, artifact scanner.Artifact) ([]previousCandidate, error) {
	const q = `SELECT a.id, a.sha256, a.version FROM artifacts a
		 JOIN artifact_status s ON a.id = s.artifact_id
		 WHERE a.ecosystem = ? AND a.name = ? AND a.id != ?
		   AND s.status IN ('CLEAN', 'SUSPICIOUS')
		 ORDER BY a.cached_at DESC`
	// Key on the stored (namespaced) ecosystem: an artifact from an extra
	// upstream index (`npm__private`) is diffed only against earlier
	// versions from the same index, never across indexes (ADR-017).
	eco := string(artifact.StoredEcosystem())
	if !model.IsMavenEcosystem(eco) {
		var c previousCandidate
		if err := s.db.QueryRowContext(ctx, q+` LIMIT 1`, eco, artifact.Name, artifact.ID).Scan(&c.id, &c.sha, &c.version); err != nil {
			return nil, err
		}
		return []previousCandidate{c}, nil
	}

	self, ok := model.ParseMavenArtifactID(artifact.ID)
	if !ok {
		return nil, sql.ErrNoRows
	}
	rows, err := s.db.QueryContext(ctx, q+fmt.Sprintf(` LIMIT %d`, mavenPreviousCandidates), eco, artifact.Name, artifact.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cands []previousCandidate
	for rows.Next() {
		var c previousCandidate
		if err := rows.Scan(&c.id, &c.sha, &c.version); err != nil {
			return nil, err
		}
		if m, ok := model.ParseMavenArtifactID(c.id); ok && m.FileKind() == self.FileKind() {
			cands = append(cands, c)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(cands) == 0 {
		return nil, sql.ErrNoRows
	}
	return cands, nil
}

// fetchBaseline returns the cached blob of the newest candidate that has one.
// A candidate whose blob is not cached (evicted, or copied by migration 047
// without one) is skipped; any other cache error stops the search. ok=false
// means no candidate blob could be read, err says why. The path is the
// backend's: the local cache file itself, or an object-store temp file the
// backend removes after a few minutes, so the caller must not delete it.
func (s *VersionDiffScanner) fetchBaseline(ctx context.Context, cands []previousCandidate) (c previousCandidate, path string, ok bool, err error) {
	for _, c := range cands {
		p, gerr := s.cache.Get(ctx, c.id)
		if gerr == nil {
			return c, p, true, nil
		}
		if !errors.Is(gerr, cache.ErrNotFound) {
			return c, "", false, fmt.Errorf("cache get previous %s: %w", c.id, gerr)
		}
		err = fmt.Errorf("cache get previous %s: %w", c.id, gerr)
	}
	return previousCandidate{}, "", false, err
}

// Scan implements the full AI-driven version-diff flow described in the package doc.
func (s *VersionDiffScanner) Scan(ctx context.Context, artifact scanner.Artifact) (scanner.ScanResult, error) {
	start := time.Now()

	// 1. Allowlist
	if s.isAllowlisted(artifact.Name) {
		return s.cleanResult(start, nil), nil
	}

	// 2. Sub-timeout
	timeout := defaultScannerTimeout
	if s.cfg.ScannerTimeout != "" {
		if d, err := time.ParseDuration(s.cfg.ScannerTimeout); err == nil && d > 0 {
			timeout = d
		}
	}
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// 3. DB query: previous CLEAN/SUSPICIOUS version
	cands, err := s.lookupPrevious(scanCtx, artifact)
	if errors.Is(err, sql.ErrNoRows) {
		// No previous version — genuinely nothing to diff. Do not insert a row.
		return s.cleanResult(start, nil), nil
	}
	if err != nil {
		// The lookup itself failed (DB lock, timeout, schema). We cannot tell
		// whether a previous version exists, so we must NOT assume "nothing to
		// diff" and silently serve CLEAN — that would also let an oversized update
		// ride a transient DB error past the terminal size guard below. Surface a
		// retryable scanner error so a required version-diff fails closed (and a
		// best-effort one degrades to fail-open in the engine).
		log.Debug().Err(err).Str("artifact", artifact.ID).
			Msg("version-diff: previous-version lookup failed, returning retryable error")
		return s.scanErrorResult(start, scanner.ErrKindRetryable, fmt.Sprintf("previous-version lookup failed: %v", err))
	}

	prevID := cands[0].id

	// 4. DB idempotency cache lookup. Use the model name we expect plus an
	//    "any prompt version" wildcard match — we want to hit cache for any
	//    prompt the bridge has used. Most-recent row wins.
	if cached, hit := s.lookupCache(scanCtx, artifact.ID, prevID); hit {
		log.Debug().Str("artifact", artifact.ID).Str("prev", prevID).
			Str("cached_verdict", cached.Verdict).Msg("version-diff: cache hit")
		return s.toResult(start, cached, true), nil
	}

	// 5. Compressed-size guard — deliberately AFTER the previous-version lookup
	// and cache check. "Couldn't scan", not "nothing to scan": at this point a
	// real diff is owed (a previous version exists and isn't cached), but the new
	// artifact is too large to ship to the bridge. Surface a terminal scanner
	// error (permanent for this artifact — retrying won't shrink it) so
	// required-mode fails closed; this closes the "pad the package past the size
	// limit to skip the diff" evasion. A first-seen oversized package has no
	// previous version and already returned CLEAN above — there is nothing to
	// evade, so it must NOT fail closed. Best-effort mode (the default) still
	// degrades to fail-open in the engine.
	maxBytes := int64(s.cfg.MaxArtifactSizeMB) * 1024 * 1024
	if maxBytes > 0 && artifact.SizeBytes > maxBytes {
		log.Debug().Str("artifact", artifact.ID).Int64("size", artifact.SizeBytes).
			Msg("version-diff: artifact exceeds max size, returning terminal error")
		return s.scanErrorResult(start, scanner.ErrKindTerminal, "artifact exceeds max size")
	}

	// 6. Fetch the baseline blob (only now, on the real diff path) + SHA256
	// verify. For Maven a newer candidate without a cached blob is skipped in
	// favour of an older cached one; if that one has its own idempotency row,
	// it answers without a bridge call.
	base, prevPath, ok, ferr := s.fetchBaseline(scanCtx, cands)
	if !ok {
		return s.cleanResult(start, ferr), nil
	}
	if base.id != prevID {
		if cached, hit := s.lookupCache(scanCtx, artifact.ID, base.id); hit {
			log.Debug().Str("artifact", artifact.ID).Str("prev", base.id).
				Str("cached_verdict", cached.Verdict).Msg("version-diff: cache hit")
			return s.toResult(start, cached, true), nil
		}
	}
	prevID, prevSHA256, prevVersion := base.id, base.sha, base.version
	if err := verifySHA256(prevPath, prevSHA256); err != nil {
		return s.cleanResult(start, fmt.Errorf("sha256 mismatch for %s: %w", prevID, err)), nil
	}

	// 7. Per-package rate limit. Throttled, not "nothing to scan": surface a
	// classified scanner error so operators who mark version-diff `required`
	// fail closed instead of serving the artifact as silently clean. Best-effort
	// (the default) still degrades to fail-open in the engine. Classified
	// `throttled`, NOT `overload`: this is intentional local backpressure on one
	// package, so it must not count toward the engine's scanner-wide circuit
	// breaker — otherwise a single hot package hammering its quota would open the
	// breaker and fail unrelated, healthy packages.
	if !s.rateLimiter.allow(artifact.Name) {
		log.Debug().Str("package", artifact.Name).Msg("version-diff: rate-limited, returning throttled error")
		return s.scanErrorResult(start, scanner.ErrKindThrottled, "rate-limited")
	}

	// 8. Circuit breaker — same throttled semantics as the rate-limit guard.
	// Classified `throttled`, NOT `overload`: this is version-diff's OWN internal
	// breaker (local self-protection after repeated bridge errors), not a signal
	// for the engine's per-scanner breaker to ALSO trip. Counting it there
	// double-broke the same scanner — version-diff's internal breaker opening fed
	// the engine breaker, which then failed every component closed. Throttled
	// fails closed for required mode without touching the engine breaker; the
	// engine breaker still opens independently on genuine retryable errors.
	if !s.breaker.allow(time.Now()) {
		log.Debug().Str("artifact", artifact.ID).Msg("version-diff: circuit open, returning throttled error")
		return s.scanErrorResult(start, scanner.ErrKindThrottled, "circuit open")
	}

	// 9. Coalesce concurrent same-pair scans through singleflight. The flight
	// owns the whole check-call-persist sequence: it re-checks the idempotency
	// cache, calls the bridge, and persists + audits BEFORE the flight key is
	// released. Persisting after Do returned left a window where a follower
	// that had already missed the cache (step 4) entered a fresh flight after
	// the leader's had finished but before its row was written, and paid for a
	// second LLM call. Followers that join the flight share the leader's result.
	flightKey := artifact.ID + "|" + prevID
	if s.beforeFlight != nil {
		s.beforeFlight()
	}
	outIface, callErr, _ := s.flightGroup.Do(flightKey, func() (any, error) {
		if cached, hit := s.lookupCache(scanCtx, artifact.ID, prevID); hit {
			return &flightOutcome{cached: &cached}, nil
		}
		req := &pb.DiffScanRequest{
			ArtifactId:         artifact.ID,
			Ecosystem:          string(artifact.Ecosystem),
			Name:               artifact.Name,
			Version:            artifact.Version,
			PreviousVersion:    prevVersion,
			LocalPath:          artifact.LocalPath,
			PreviousPath:       prevPath,
			OriginalFilename:   artifact.Filename,
			LocalPathSha256:    strings.ToLower(artifact.SHA256),
			PreviousPathSha256: strings.ToLower(prevSHA256),
			PromptVersion:      "", // bridge ignores this — it computes its own SHA from prompt file
		}
		resp, err := s.client.ScanArtifactDiff(scanCtx, req)
		if err != nil {
			return nil, err
		}
		if resp == nil {
			return nil, fmt.Errorf("unexpected nil response")
		}
		if s.afterBridge != nil {
			s.afterBridge()
		}
		mapping := s.mapVerdict(resp)
		if mapping.scanErr == nil {
			s.recordVerdict(scanCtx, artifact, prevID, prevVersion, resp, mapping)
		}
		return &flightOutcome{resp: resp, mapping: mapping}, nil
	})
	if callErr != nil {
		s.breaker.recordFailure(time.Now())
		return s.cleanResult(start, fmt.Errorf("bridge call failed: %w", callErr)), nil
	}
	out, ok := outIface.(*flightOutcome)
	if !ok || out == nil {
		s.breaker.recordFailure(time.Now())
		return s.cleanResult(start, fmt.Errorf("bridge call: unexpected response type %T", outIface)), nil
	}
	if out.cached != nil {
		log.Debug().Str("artifact", artifact.ID).Str("prev", prevID).
			Str("cached_verdict", out.cached.Verdict).Msg("version-diff: cache hit (in flight)")
		return s.toResult(start, *out.cached, true), nil
	}
	s.breaker.recordSuccess()
	mapping := out.mapping

	// UNKNOWN (or unexpected) verdicts are scanner errors — returned before any
	// persistence (the flight skips recordVerdict) so required-scanner
	// fail-closed handling applies and the idempotency cache never stores an
	// UNKNOWN row.
	if mapping.scanErr != nil {
		return scanner.ScanResult{
			Verdict:        scanner.VerdictClean,
			Confidence:     0,
			ScannerID:      scannerName,
			ScannerVersion: scannerVersion,
			Duration:       time.Since(start),
			ScannedAt:      start,
			Error:          mapping.scanErr,
		}, mapping.scanErr
	}

	// 13. Shadow mode override
	finalVerdict := mapping.finalVerdict
	finalFindings := mapping.findings
	if strings.EqualFold(s.cfg.Mode, "shadow") {
		finalVerdict = scanner.VerdictClean
		finalFindings = nil
	}

	return scanner.ScanResult{
		Verdict:        finalVerdict,
		Confidence:     mapping.confidence,
		Findings:       finalFindings,
		ScannerID:      scannerName,
		ScannerVersion: scannerVersion,
		Duration:       time.Since(start),
		ScannedAt:      start,
	}, nil
}

// --- Helpers ---------------------------------------------------------------

// flightOutcome is the shared result of one singleflight execution: either an
// idempotency-cache hit found on the in-flight re-check, or a fresh bridge
// response with its verdict mapping (already persisted/audited by the flight).
type flightOutcome struct {
	cached  *cachedRow
	resp    *pb.DiffScanResponse
	mapping verdictMapping
}

// recordVerdict runs once per flight (never per follower): it logs the AI
// verdict, persists the idempotency row and writes the downgrade audit entry.
func (s *VersionDiffScanner) recordVerdict(
	ctx context.Context,
	artifact scanner.Artifact,
	prevID, prevVersion string,
	resp *pb.DiffScanResponse,
	mapping verdictMapping,
) {
	// Observability: surface successful AI verdicts at INFO level so operators
	// (and e2e tests) can confirm the bridge actually reached the LLM.
	log.Info().
		Str("artifact", artifact.ID).
		Str("prev", prevID).
		Str("ai_verdict", resp.Verdict).
		Float32("ai_confidence", resp.Confidence).
		Str("ai_model", resp.ModelUsed).
		Int32("ai_tokens", resp.TokensUsed).
		Bool("input_truncated", resp.InputTruncated).
		Msg("version-diff: ai scan completed")

	// Persist (skip on SUSPICIOUS→CLEAN downgrade so a future prompt
	// improvement can re-evaluate without being shadowed by a cached
	// "downgraded CLEAN" row).
	// The LLM call is already paid for, so the INSERT must not die with the
	// leader's request context (client disconnect, scan timeout): otherwise
	// the next scan of the pair pays for the same call again. Detach from
	// cancellation but keep a short bound of its own.
	persisted := false
	if mapping.persistRow {
		persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), persistTimeout)
		persisted = s.persistRow(persistCtx, artifact, prevID, prevVersion, resp, mapping)
		cancel()
	}

	// Audit on downgrade only if this flight actually inserted the row (an ON
	// CONFLICT no-op means another replica/retry already recorded it). The
	// low-confidence SUSPICIOUS→CLEAN downgrade is audited even though no row
	// is persisted, because the downgrade decision itself is the signal.
	if mapping.auditDowngrade && (persisted || !mapping.persistRow) {
		s.writeDowngradeAudit(artifact.ID, mapping.originalVerdict, mapping.finalVerdict, resp.Confidence, mapping.auditReason)
	}
}

type cachedRow struct {
	Verdict     string
	AIVerdict   sql.NullString
	Confidence  sql.NullFloat64
	Explanation sql.NullString
	Model       sql.NullString
}

// lookupCache reads the most-recent persisted row for the (new, prev) pair.
// Cache is intentionally model/prompt-agnostic on read: the bridge may have
// upgraded its prompt or model since the row was written, but the verdict
// recorded then is still operationally valid (we only persist successful LLM
// outcomes; UNKNOWN never reaches the DB). When the operator wants forced
// re-evaluation, they delete rows by `ai_prompt_version` (see docs/scanners/
// version-diff.md). If a stricter "model+prompt match" lookup is required,
// extend this query — but keep equality, not COALESCE, so the unique index
// `uq_version_diff_pair` is usable.
func (s *VersionDiffScanner) lookupCache(ctx context.Context, artifactID, prevID string) (cachedRow, bool) {
	var row cachedRow
	err := s.db.QueryRowContext(ctx,
		`SELECT verdict, ai_verdict, ai_confidence, ai_explanation, ai_model_used
		   FROM version_diff_results
		  WHERE artifact_id = ? AND previous_artifact = ?
		    AND ai_model_used IS NOT NULL    -- v2.0+ rows only (legacy v1.x has NULL)
		  ORDER BY diff_at DESC LIMIT 1`,
		artifactID, prevID,
	).Scan(&row.Verdict, &row.AIVerdict, &row.Confidence, &row.Explanation, &row.Model)
	if err != nil {
		return cachedRow{}, false
	}
	return row, true
}

type verdictMapping struct {
	finalVerdict    scanner.Verdict
	originalVerdict scanner.Verdict
	confidence      float32
	findings        []scanner.Finding
	persistRow      bool
	auditDowngrade  bool
	auditReason     string
	scanErr         *scanner.ScanError
}

func (s *VersionDiffScanner) mapVerdict(resp *pb.DiffScanResponse) verdictMapping {
	minConf := s.cfg.MinConfidence
	if minConf == 0 {
		minConf = defaultMinConfidence
	}
	mp := verdictMapping{confidence: resp.Confidence}

	switch strings.ToUpper(resp.Verdict) {
	case "MALICIOUS":
		// Asymmetric downgrade: cross-version diff is structurally weaker than
		// single-version content analysis, so MALICIOUS always becomes SUSPICIOUS
		// regardless of confidence (low-confidence MALICIOUS is still a stronger
		// signal than mid-confidence SUSPICIOUS).
		mp.originalVerdict = scanner.VerdictMalicious
		mp.finalVerdict = scanner.VerdictSuspicious
		mp.persistRow = true
		mp.auditDowngrade = true
		mp.auditReason = "asymmetric-diff-downgrade"
		mp.findings = appendFindings(nil, resp.Findings, scanner.SeverityCritical)
	case "SUSPICIOUS":
		mp.originalVerdict = scanner.VerdictSuspicious
		if resp.Confidence < minConf {
			// Low-confidence downgrade — return CLEAN to caller, write audit row,
			// but DO NOT persist a cache row. A future prompt improvement that
			// would correctly classify this pair MALICIOUS must not be shadowed
			// by a cached "downgraded CLEAN".
			mp.finalVerdict = scanner.VerdictClean
			mp.confidence = 0 // do not surface SUSPICIOUS confidence on a CLEAN result
			mp.persistRow = false
			mp.auditDowngrade = true
			mp.auditReason = "below-min-confidence"
		} else {
			mp.finalVerdict = scanner.VerdictSuspicious
			mp.persistRow = true
			sev := scanner.SeverityHigh
			if resp.Confidence < 0.75 {
				sev = scanner.SeverityMedium
			}
			mp.findings = appendFindings(nil, resp.Findings, sev)
		}
	case "CLEAN":
		mp.originalVerdict = scanner.VerdictClean
		mp.finalVerdict = scanner.VerdictClean
		mp.persistRow = true
	case "UNKNOWN":
		fallthrough
	default:
		// UNKNOWN is a scanner error, not a clean result. Do NOT persist — the
		// idempotency cache must never store UNKNOWN — and surface a retryable
		// error so required-scanner fail-closed handling applies.
		mp.originalVerdict = scanner.VerdictClean
		mp.finalVerdict = scanner.VerdictClean
		mp.persistRow = false
		mp.scanErr = scanner.NewScanError(scanner.ErrKindRetryable, fmt.Errorf("version-diff returned unknown verdict %q", resp.Verdict))
	}
	return mp
}

func appendFindings(out []scanner.Finding, descriptions []string, severity scanner.Severity) []scanner.Finding {
	for _, d := range descriptions {
		out = append(out, scanner.Finding{
			Severity:    severity,
			Category:    "version-diff:ai",
			Description: d,
		})
	}
	if len(out) == 0 {
		out = append(out, scanner.Finding{
			Severity:    severity,
			Category:    "version-diff:ai",
			Description: "AI-detected anomaly in version diff",
		})
	}
	return out
}

// persistRow inserts a verdict row. Returns true if the INSERT actually
// affected a row (i.e. there was no conflict). False on conflict or DB error.
func (s *VersionDiffScanner) persistRow(
	ctx context.Context,
	artifact scanner.Artifact,
	prevID, prevVersion string,
	resp *pb.DiffScanResponse,
	mp verdictMapping,
) bool {
	modelName := resp.ModelUsed
	if modelName == "" {
		modelName = "unknown" // never empty — empty would collide with legacy NULL rows
	}
	prompt := resp.PromptVersion
	if prompt == "" {
		prompt = "unknown" // never empty — same reasoning
	}

	// findings_json is the LLM's structured findings list, JSON-encoded.
	// Empty list when no findings — never silently dropped.
	findingsJSON, mErr := json.Marshal(resp.Findings)
	if mErr != nil {
		findingsJSON = []byte("[]")
	}

	res, err := s.db.ExecContext(ctx,
		`INSERT INTO version_diff_results
		 (artifact_id, previous_artifact, diff_at,
		  files_added, files_modified, files_removed,
		  size_ratio, max_entropy_delta,
		  verdict, findings_json,
		  ai_verdict, ai_confidence, ai_explanation, ai_model_used, ai_prompt_version,
		  ai_tokens_used, previous_version, scanner_version)
		 VALUES (?, ?, ?,
		         ?, ?, ?,
		         NULL, NULL,
		         ?, ?,
		         ?, ?, ?, ?, ?,
		         ?, ?, ?)
		 ON CONFLICT (artifact_id, previous_artifact, ai_model_used, ai_prompt_version) DO NOTHING`,
		artifact.ID, prevID, time.Now().UTC(),
		resp.FilesAdded, resp.FilesModified, resp.FilesRemoved,
		string(mp.finalVerdict),
		string(findingsJSON),
		strings.ToUpper(resp.Verdict), resp.Confidence, truncateUTF8(resp.Explanation, 500),
		modelName, prompt,
		resp.TokensUsed, prevVersion, scannerVersion,
	)
	if err != nil {
		log.Warn().Err(err).Str("artifact", artifact.ID).
			Msg("version-diff: failed to persist row (cache write)")
		return false
	}
	rows, _ := res.RowsAffected()
	return rows > 0
}

func (s *VersionDiffScanner) toResult(start time.Time, row cachedRow, fromCache bool) scanner.ScanResult {
	verdict := scanner.Verdict(row.Verdict)
	conf := float32(0)
	if row.Confidence.Valid {
		conf = float32(row.Confidence.Float64)
	}
	res := scanner.ScanResult{
		Verdict:        verdict,
		Confidence:     conf,
		ScannerID:      scannerName,
		ScannerVersion: scannerVersion,
		Duration:       time.Since(start),
		ScannedAt:      start,
	}
	if strings.EqualFold(s.cfg.Mode, "shadow") {
		res.Verdict = scanner.VerdictClean
		res.Findings = nil
	} else if verdict == scanner.VerdictSuspicious && row.Explanation.Valid {
		res.Findings = []scanner.Finding{{
			Severity:    scanner.SeverityHigh,
			Category:    "version-diff:ai",
			Description: row.Explanation.String,
		}}
	}
	return res
}

func (s *VersionDiffScanner) writeDowngradeAudit(artifactID string, original, final scanner.Verdict, confidence float32, reason string) {
	metaBytes, mErr := json.Marshal(struct {
		Scanner           string  `json:"scanner"`
		OriginalVerdict   string  `json:"original_verdict"`
		DowngradedVerdict string  `json:"downgraded_verdict"`
		AIConfidence      float32 `json:"ai_confidence"`
		Reason            string  `json:"reason"`
	}{
		Scanner:           scannerName,
		OriginalVerdict:   string(original),
		DowngradedVerdict: string(final),
		AIConfidence:      confidence,
		Reason:            reason,
	})
	if mErr != nil {
		// Should never happen with these stable types, but if it does, log
		// and skip the entry so we don't write malformed JSON to the audit log.
		log.Warn().Err(mErr).Str("artifact", artifactID).
			Msg("version-diff: failed to marshal downgrade audit metadata")
		return
	}
	if err := adapter.WriteAuditLog(s.db, model.AuditEntry{
		Timestamp:    time.Now().UTC(),
		EventType:    model.EventScannerVerdictDowngraded,
		ArtifactID:   artifactID,
		Reason:       fmt.Sprintf("version-diff: %s → %s (%s)", original, final, reason),
		MetadataJSON: string(metaBytes),
	}); err != nil {
		log.Warn().Err(err).Str("artifact", artifactID).
			Msg("version-diff: failed to write downgrade audit_log entry")
	}
}

// cleanResult is version-diff's TRUE fail-open path: "couldn't compare against
// the previous version" (predecessor blob missing from cache, SHA mismatch on
// the previous version, a transient bridge hiccup) — NOT "found something bad".
//
// It deliberately does NOT set ScanResult.Error. Surfacing the error would make
// the engine promote it to a classified scan error (engine.go scanOne:
// `if err == nil && result.Error != nil { err = result.Error }`), which for the
// REQUIRED, enrichment-class version-diff scanner would (1) fail the request
// closed and (2) count toward its circuit breaker — the cascade ADR-013 fixes
// (a burst of cache-miss/bridge-hiccup fail-opens would open the breaker and
// fast-fail every unrelated artifact as overload). The error is logged for
// observability and dropped from the result. Conditions that must genuinely fail
// CLOSED for a required scanner (UNKNOWN verdict, the size-evasion guard, the
// per-package rate limit, the internal breaker) use scanErrorResult instead.
func (s *VersionDiffScanner) cleanResult(start time.Time, err error) scanner.ScanResult {
	if err != nil {
		log.Warn().Err(err).Msg("version-diff: fail-open")
	}
	return scanner.ScanResult{
		Verdict:        scanner.VerdictClean,
		Confidence:     0,
		ScannerID:      scannerName,
		ScannerVersion: scannerVersion,
		Duration:       time.Since(start),
		ScannedAt:      start,
	}
}

// scanErrorResult builds a classified scanner error for "couldn't scan"
// conditions: backend overload (circuit open), per-package throttling (rate
// limit), and the terminal size guard (artifact too large to ever diff). The
// kind matters downstream — only overload counts toward the engine's
// scanner-health breaker; throttled and terminal do not. Unlike cleanResult's fail-open
// path, the error lands in ScanReport.Errored so required-mode fails closed
// (e.g. closing the "pad the package past the size limit to skip the diff"
// evasion); the result still carries VerdictClean so best-effort mode keeps
// degrading to fail-open in the engine. The error is returned via both
// ScanResult.Error and the second return value, mirroring the UNKNOWN path.
func (s *VersionDiffScanner) scanErrorResult(start time.Time, kind scanner.ScanErrorKind, reason string) (scanner.ScanResult, error) {
	scanErr := scanner.NewScanError(kind, fmt.Errorf("version-diff: %s", reason))
	return scanner.ScanResult{
		Verdict:        scanner.VerdictClean,
		Confidence:     0,
		ScannerID:      scannerName,
		ScannerVersion: scannerVersion,
		Duration:       time.Since(start),
		ScannedAt:      start,
		Error:          scanErr,
	}, scanErr
}

func (s *VersionDiffScanner) isAllowlisted(name string) bool {
	lower := strings.ToLower(name)
	for _, a := range s.cfg.Allowlist {
		if strings.ToLower(a) == lower {
			return true
		}
	}
	return false
}

// verifySHA256 hashes the file at path and compares to the expected hex string.
// Empty expected = skip verification.
func verifySHA256(path, expected string) error {
	if expected == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("read: %w", err)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("sha256 mismatch: got %s, want %s", actual, expected)
	}
	return nil
}

// truncateUTF8 returns the longest prefix of s that fits in maxBytes bytes
// without splitting a UTF-8 codepoint. Use this when persisting LLM output
// that may contain multi-byte characters — naive `s[:maxBytes]` could write
// invalid UTF-8 and corrupt downstream JSON parsers.
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	// Find the largest valid UTF-8 boundary <= maxBytes.
	end := maxBytes
	for end > 0 {
		_, size := utf8.DecodeLastRuneInString(s[:end])
		if size > 0 && utf8.ValidString(s[:end]) {
			break
		}
		end--
	}
	return s[:end]
}
