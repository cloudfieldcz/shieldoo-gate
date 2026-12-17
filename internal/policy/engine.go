package policy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/license"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/cloudfieldcz/shieldoo-gate/internal/sbom"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// EngineConfig configures the policy engine thresholds and allowlist.
type EngineConfig struct {
	Mode                        PolicyMode
	BlockIfVerdict              scanner.Verdict
	QuarantineIfVerdict         scanner.Verdict
	MinimumConfidence           float32
	BehavioralMinimumConfidence float32
	Allowlist                   []string
	AITriage                    config.AITriageConfig
	OnScanError                 ScanErrorMode
	RetryAfter                  time.Duration
	ScannerCriticality          map[string]scanner.Criticality
}

// TriageClient is the interface for AI triage calls (Phase 3).
type TriageClient interface {
	Triage(ctx context.Context, req TriageRequest) (TriageResponse, error)
}

// TriageRequest holds the input for an AI triage call.
type TriageRequest struct {
	Ecosystem string
	Name      string
	Version   string
	Findings  []TaggedFinding
}

// TriageResponse holds the AI triage decision.
type TriageResponse struct {
	Decision    string // "ALLOW" or "QUARANTINE"
	Confidence  float32
	Explanation string
	ModelUsed   string
	TokensUsed  int
	CacheHit    bool
}

// TriageCacheStore is the interface for triage decision caching (Phase 3).
type TriageCacheStore interface {
	Get(key string) (*TriageResponse, error)
	Set(key string, resp TriageResponse, ttl time.Duration) error
}

// Engine evaluates scan results against policy rules and returns a PolicyResult.
type Engine struct {
	mu             sync.RWMutex
	cfg            EngineConfig
	allowlist      []AllowlistEntry
	db             *config.GateDB
	triageClient   TriageClient
	triageCache    TriageCacheStore
	circuitBreaker *CircuitBreaker
	rateLimiter    *TriageRateLimiter
	cacheTTL       time.Duration

	// license + SBOM integration (Phase 3). nil when disabled.
	licenseEval     license.Evaluator
	licenseResolver *license.Resolver
	sbomStore       sbom.Storage
	onSBOMError     license.Action // allow | warn | block
	licenseEnabled  bool
}

// NewEngine creates a new Engine with the supplied configuration.
// db may be nil — in that case only static allowlist is used.
// triageClient and triageCache may be nil — triage features degrade gracefully.
func NewEngine(cfg EngineConfig, db *config.GateDB, opts ...EngineOption) *Engine {
	var parsed []AllowlistEntry
	for _, raw := range cfg.Allowlist {
		entry, err := ParseAllowlistEntry(raw)
		if err != nil {
			// Fail closed: an unparsable entry allowlists nothing.
			log.Warn().Err(err).Msg("policy: ignoring invalid allowlist entry")
			continue
		}
		parsed = append(parsed, entry)
	}
	if cfg.OnScanError == "" {
		cfg.OnScanError = ScanErrorModeQuarantine
	}
	if cfg.RetryAfter <= 0 {
		cfg.RetryAfter = 30 * time.Second
	}
	if cfg.ScannerCriticality == nil {
		cfg.ScannerCriticality = map[string]scanner.Criticality{}
	}
	e := &Engine{cfg: cfg, allowlist: parsed, db: db}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// EngineOption configures optional Engine dependencies.
type EngineOption func(*Engine)

// WithTriageClient sets the AI triage client on the engine.
func WithTriageClient(tc TriageClient) EngineOption {
	return func(e *Engine) { e.triageClient = tc }
}

// WithTriageCache sets the triage cache store on the engine.
func WithTriageCache(cs TriageCacheStore) EngineOption {
	return func(e *Engine) { e.triageCache = cs }
}

// WithCircuitBreaker sets the circuit breaker on the engine.
func WithCircuitBreaker(cb *CircuitBreaker) EngineOption {
	return func(e *Engine) { e.circuitBreaker = cb }
}

// WithRateLimiter sets the rate limiter on the engine.
func WithRateLimiter(rl *TriageRateLimiter) EngineOption {
	return func(e *Engine) { e.rateLimiter = rl }
}

// Mode returns the current policy evaluation mode.
func (e *Engine) Mode() PolicyMode {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg.Mode
}

// SetMode changes the policy evaluation mode at runtime.
func (e *Engine) SetMode(m PolicyMode) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg.Mode = m
}

// WithCacheTTL sets the triage cache TTL.
func WithCacheTTL(ttl time.Duration) EngineOption {
	return func(e *Engine) { e.cacheTTL = ttl }
}

// WithLicenseEvaluator wires SPDX-based license policy evaluation.
// resolver provides the effective policy per project; sbomStore provides the
// pre-extracted license list for each artifact. Both are required — passing
// nil for either disables license enforcement entirely.
func WithLicenseEvaluator(eval license.Evaluator, resolver *license.Resolver, sbomStore sbom.Storage, onSBOMError license.Action) EngineOption {
	return func(e *Engine) {
		if eval == nil || resolver == nil || sbomStore == nil {
			return
		}
		e.licenseEval = eval
		e.licenseResolver = resolver
		e.sbomStore = sbomStore
		if onSBOMError == "" {
			onSBOMError = license.ActionAllow
		}
		e.onSBOMError = onSBOMError
		e.licenseEnabled = true
	}
}

// LicenseResolver exposes the wired resolver so callers (e.g. the admin API)
// can push runtime-mutable global-policy changes in without reaching into
// private fields. Returns nil when license enforcement is not enabled.
func (e *Engine) LicenseResolver() *license.Resolver {
	return e.licenseResolver
}

// OnSBOMError returns the configured behavior for artifacts that lack SBOM
// data. Thread-safe.
func (e *Engine) OnSBOMError() license.Action {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.onSBOMError
}

// SetOnSBOMError updates the on_sbom_error action at runtime. Thread-safe.
// Accepts the three license.Action values; any other value is ignored.
func (e *Engine) SetOnSBOMError(a license.Action) {
	switch a {
	case license.ActionAllow, license.ActionWarn, license.ActionBlock:
	default:
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onSBOMError = a
}

// Override kinds. An "allow" override lets a package through despite a block;
// a "deny" override blocks a package despite an allowance. Overrides are
// strictly per project (ADR-023): deny beats allow within the project, and a
// row without a project (project_id IS NULL) never matches.
const (
	OverrideKindAllow = "allow"
	OverrideKindDeny  = "deny"
)

// OverrideHit identifies the active override that matched a request.
type OverrideHit struct {
	ID   int64
	Kind string // OverrideKindAllow | OverrideKindDeny
}

// lookupOverride resolves the active override for the given (ecosystem, name,
// version) tuple in the request's project. Returns the matching row's ID, its
// kind ("allow" or "deny"), and true on a hit.
//
// Resolution precedence (ADR-023):
//  1. Project DENY  (project_id = current, kind = 'deny')
//  2. Project ALLOW (project_id = current, kind = 'allow')
//
// Within a tier the most recently created row wins. The project is read from
// ctx via project.FromContext. When no project is on context, no override
// matches.
//
// Pass version="" for name-only requests; only package-scoped overrides will
// match in that case.
func (e *Engine) lookupOverride(ctx context.Context, ecosystem scanner.Ecosystem, name, version string) (int64, string, bool) {
	if e == nil || e.db == nil {
		return 0, "", false
	}

	proj := project.FromContext(ctx)
	if proj == nil || proj.ID <= 0 {
		return 0, "", false
	}

	// Detach from request context — the HTTP request context may already be
	// canceled by the time policy evaluation runs (e.g. client disconnected
	// during scan). Override checks must succeed regardless of client state.
	dbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	now := time.Now().UTC()

	// Override rows store the canonical name (override writes run the name
	// through scanner.CanonicalPackageName); compare in the same form so a
	// NuGet `Newtonsoft.Json` or PyPI `Foo_Bar` request matches.
	name = scanner.CanonicalPackageName(ecosystem, name)
	// Same for the version: NuGet versions are case-insensitive (#406).
	version = scanner.CanonicalVersion(ecosystem, version)

	if id, ok := e.queryOverride(dbCtx, ecosystem, name, version, OverrideKindDeny, proj.ID, now); ok {
		return id, OverrideKindDeny, true
	}
	if id, ok := e.queryOverride(dbCtx, ecosystem, name, version, OverrideKindAllow, proj.ID, now); ok {
		return id, OverrideKindAllow, true
	}
	return 0, "", false
}

// OverrideNameColumn returns the SQL expression for policy_overrides.name to
// compare against a scanner.CanonicalPackageName-normalised name. NuGet ids
// are case-insensitive (also on an extra index, `nuget__<index>`), so it
// compares LOWER(name): rows written before
// override names were normalised on every write path keep matching. Other
// ecosystems compare the column as is.
func OverrideNameColumn(ecosystem scanner.Ecosystem) string {
	if scanner.BaseEcosystem(ecosystem) == scanner.EcosystemNuGet {
		return "LOWER(name)"
	}
	return "name"
}

// OverrideVersionColumn is OverrideNameColumn for policy_overrides.version,
// compared against a scanner.CanonicalVersion-normalised version: NuGet
// versions are case-insensitive (`2.0.0-RC1` = `2.0.0-rc1`), so a row written
// before versions were normalised (data migration 049 rewrites them) keeps
// matching. Other ecosystems compare the column as is.
func OverrideVersionColumn(ecosystem scanner.Ecosystem) string {
	if scanner.BaseEcosystem(ecosystem) == scanner.EcosystemNuGet {
		return "LOWER(version)"
	}
	return "version"
}

// queryOverride runs one tier of the precedence ladder for one project.
func (e *Engine) queryOverride(ctx context.Context, ecosystem scanner.Ecosystem, name, version, kind string, projectID int64, now time.Time) (int64, bool) {
	nameExpr := OverrideNameColumn(ecosystem)
	versionExpr := OverrideVersionColumn(ecosystem)
	// An ALLOW of a disabled project never applies (#417), even when a
	// request still carries the project (stale project cache on another
	// replica). A DENY keeps blocking: ignoring it could only serve more.
	enabledFilter := ""
	if kind == OverrideKindAllow {
		enabledFilter = ` AND EXISTS (SELECT 1 FROM projects p WHERE p.id = policy_overrides.project_id AND p.enabled = TRUE)`
	}
	var id int64
	err := e.db.QueryRowContext(ctx,
		`SELECT id FROM policy_overrides
		 WHERE ecosystem = ? AND `+nameExpr+` = ? AND revoked = FALSE
		   AND kind = ? AND project_id = ?
		   AND (expires_at IS NULL OR expires_at > ?)
		   AND (scope = 'package' OR (scope = 'version' AND `+versionExpr+` = ?))`+enabledFilter+`
		 ORDER BY created_at DESC, id DESC LIMIT 1`,
		string(ecosystem), name, kind, projectID, now, version,
	).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, false
		}
		log.Error().Err(err).
			Str("ecosystem", string(ecosystem)).
			Str("name", name).
			Str("version", version).
			Str("kind", kind).
			Msg("queryOverride: query error")
		return 0, false
	}
	return id, true
}

// lookupOverrideByArtifactID resolves an override using the artifact's
// (ecosystem, name, version) read from the artifacts table. Used by the
// cache-hit paths which only have the opaque artifact ID. Same precedence as
// lookupOverride.
func (e *Engine) lookupOverrideByArtifactID(ctx context.Context, artifactID string) (int64, string, bool) {
	if e == nil || e.db == nil || artifactID == "" {
		return 0, "", false
	}
	// Overrides are per project (ADR-023); without one there is nothing to
	// look up, so skip the artifacts query (license re-evaluation walks every
	// artifact without a project).
	if p := project.FromContext(ctx); p == nil || p.ID <= 0 {
		return 0, "", false
	}

	dbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var (
		ecosystem string
		name      string
		version   string
	)
	err := e.db.QueryRowContext(dbCtx,
		`SELECT ecosystem, name, version FROM artifacts WHERE id = ?`,
		artifactID,
	).Scan(&ecosystem, &name, &version)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			log.Error().Err(err).Str("artifact_id", artifactID).Msg("lookupOverrideByArtifactID: artifact lookup error")
		}
		return 0, "", false
	}
	return e.lookupOverride(ctx, scanner.Ecosystem(ecosystem), name, version)
}

// LookupOverrideForArtifact returns the override that the request's project
// holds for a stored artifact. Serve-time gates use it to decide whether a
// shared QUARANTINED status blocks this project (ADR-023).
func (e *Engine) LookupOverrideForArtifact(ctx context.Context, artifactID string) (OverrideHit, bool) {
	id, kind, ok := e.lookupOverrideByArtifactID(ctx, artifactID)
	if !ok {
		return OverrideHit{}, false
	}
	return OverrideHit{ID: id, Kind: kind}, true
}

// HasOverride returns the matching override's ID and true if the request's
// project holds an active, non-revoked, non-expired ALLOW override that would
// let the given (ecosystem, name, version) tuple through. A project DENY
// override wins and makes HasOverride return false. DENY overrides are
// surfaced through Evaluate / EvaluateLicensesOnly.
//
// This signature is preserved for the typosquat pre-scan path, where the only
// meaningful question is "should this be let through despite the typosquat
// suspicion." The override ID is recorded in audit-log MetadataJSON so
// operators can trace which override let a request through.
//
// Pass version="" for name-only requests (only package-scoped overrides will
// match); pass the real version for tarball-level requests.
func (e *Engine) HasOverride(ctx context.Context, ecosystem scanner.Ecosystem, name, version string) (int64, bool) {
	id, kind, ok := e.lookupOverride(ctx, ecosystem, name, version)
	if !ok || kind != OverrideKindAllow {
		return 0, false
	}
	return id, true
}

// OnScanError returns the configured policy.on_scan_error mode. Thread-safe.
func (e *Engine) OnScanError() ScanErrorMode {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg.OnScanError
}

// RetryAfter returns the configured Retry-After hint for pull-path 503
// responses. Thread-safe.
func (e *Engine) RetryAfter() time.Duration {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.cfg.RetryAfter > 0 {
		return e.cfg.RetryAfter
	}
	return 30 * time.Second
}

// Evaluate applies the policy to the given artifact and scan results. It is a
// compatibility wrapper over EvaluateReport for callers that only have stored
// results (cache/license re-evaluation, legacy tests) and therefore cannot
// distinguish a scanner failure from a clean result.
func (e *Engine) Evaluate(ctx context.Context, artifact scanner.Artifact, scanResults []scanner.ScanResult) PolicyResult {
	return e.EvaluateReport(ctx, artifact, scanner.ScanReport{Results: scanResults, Errored: map[string]*scanner.ScanError{}})
}

// EvaluateReport applies the policy to a full ScanReport. DB overrides are
// checked first, then static allowlist, then license policy, then required
// scanner availability (per on_scan_error), then verdict rules.
//
// Action and Reason answer the current request (project overrides and the
// project's license policy included). BaseAction and BaseReason hold the
// shared verdict: no override, no project, global license policy only, with
// the reason marked soft or hard (ADR-023). Adapters persist the shared
// artifact_status from the base verdict.
func (e *Engine) EvaluateReport(ctx context.Context, artifact scanner.Artifact, report scanner.ScanReport) PolicyResult {
	st := &evalState{artifact: artifact, report: report}
	shared := e.sharedVerdict(ctx, st)

	var result PolicyResult
	id, kind, ok := e.lookupOverride(ctx, artifact.Ecosystem, artifact.Name, artifact.Version)
	switch {
	case ok && kind == OverrideKindAllow && isHardBlock(shared):
		// Security invariant 1: a project ALLOW override never serves a
		// hard verdict (threat feed, hash verifier). The first fetch has no
		// artifact_status row yet, so the serve gate cannot catch it; the
		// result must already block. A DENY override still applies.
		result = shared
	case ok:
		// DB override: deny and allow both intentionally bypass scanner availability.
		result = PolicyResult{OverrideID: id, OverrideKind: kind, ScanUnavailable: shared.ScanUnavailable}
		if kind == OverrideKindDeny {
			result.Action = ActionBlock
			result.Reason = fmt.Sprintf("project policy override (deny): %s:%s:%s [override_id=%d]", artifact.Ecosystem, artifact.Name, artifact.Version, id)
		} else {
			result.Action = ActionAllow
			result.Reason = fmt.Sprintf("project policy override (allow): %s:%s:%s [override_id=%d]", artifact.Ecosystem, artifact.Name, artifact.Version, id)
		}
	default:
		result = e.evaluateBase(ctx, st)
	}
	result.BaseAction = shared.Action
	result.BaseReason = shared.Reason
	return result
}

// isHardBlock reports whether a shared verdict refuses the artifact with a
// hard quarantine reason, which no project ALLOW override may accept.
func isHardBlock(shared PolicyResult) bool {
	switch shared.Action {
	case ActionBlock, ActionQuarantine:
		return model.IsHardQuarantine(shared.Reason)
	}
	return false
}

// evalState memoizes the project-independent scan step, so one request
// evaluates scanner verdicts (and AI triage) only once.
type evalState struct {
	artifact    scanner.Artifact
	report      scanner.ScanReport
	scanDone    bool
	scan        PolicyResult
	scanHard    bool
	unavailable []ScanUnavailable
}

// scanStep returns the verdict of the scanner-availability and verdict rules,
// without license warnings.
func (e *Engine) scanStep(ctx context.Context, st *evalState) PolicyResult {
	if st.scanDone {
		return st.scan
	}
	st.scanDone = true
	st.unavailable = e.requiredScannerUnavailable(st.report)
	st.scan, st.scanHard = e.evaluateScan(ctx, st.artifact, st.report, st.unavailable)
	return st.scan
}

// withWarnings returns a copy of r with warnings put in front of its own.
func withWarnings(r PolicyResult, warnings []string) PolicyResult {
	if len(warnings) > 0 {
		r.Warnings = append(append([]string{}, warnings...), r.Warnings...)
	}
	return r
}

// sharedVerdict returns the project-free verdict with a classified reason.
// A scanner block wins over a license block, so a license reason never hides
// a scanner verdict from the serve gate.
func (e *Engine) sharedVerdict(ctx context.Context, st *evalState) PolicyResult {
	if isAllowlisted(st.artifact, e.allowlist) {
		return PolicyResult{Action: ActionAllow, Reason: "artifact is in allowlist"}
	}
	scan := e.scanStep(ctx, st)
	// A retryable outage is not a quarantine: the row waits for a rescan. A
	// terminal error never clears, so it stays a soft quarantine; a rescan
	// loop would re-scan the artifact forever.
	if scan.Reason == scanUnavailableReason && !hasTerminalError(scan.ScanUnavailable) {
		return PolicyResult{Action: ActionRetryLater, Reason: model.ScanUnavailableReason, ScanUnavailable: scan.ScanUnavailable}
	}
	switch scan.Action {
	case ActionBlock, ActionQuarantine, ActionRetryLater:
		if st.scanHard {
			scan.Reason = model.HardQuarantinePrefixThreatFeed + " " + scan.Reason
		} else {
			scan.Reason = model.SoftReason(scan.Reason)
		}
		return scan
	}
	lic, handled := e.evaluateLicenses(project.WithoutProject(ctx), st.artifact, st.report.Results)
	if handled {
		lic.Reason = model.SoftLicenseReason(lic.Reason)
		lic.ScanUnavailable = scan.ScanUnavailable
		return lic
	}
	return withWarnings(scan, lic.Warnings)
}

// evaluateBase applies every policy step except DB overrides, with the
// license policy of the project on ctx.
func (e *Engine) evaluateBase(ctx context.Context, st *evalState) PolicyResult {
	// Static allowlist check.
	if isAllowlisted(st.artifact, e.allowlist) {
		return PolicyResult{Action: ActionAllow, Reason: "artifact is in allowlist"}
	}
	scan := e.scanStep(ctx, st)

	// License policy check (between allowlist and verdict aggregation). License
	// violations are authoritative — they short-circuit the rest of the policy
	// evaluation. A scanner outage is still recorded on the result so it is
	// audited even when license policy blocks first.
	licResult, licHandled := e.evaluateLicenses(ctx, st.artifact, st.report.Results)
	if licHandled {
		if len(st.unavailable) > 0 {
			licResult.ScanUnavailable = st.unavailable
		}
		return licResult
	}
	return withWarnings(scan, licResult.Warnings)
}

// scanUnavailableReason is the policy reason for a missing required verdict.
const scanUnavailableReason = "required scanner unavailable"

// evaluateScan applies required-scanner availability and the verdict rules.
// hard is true when an integrity scanner (threat feed, hash verifier) found
// the artifact malicious.
func (e *Engine) evaluateScan(ctx context.Context, artifact scanner.Artifact, report scanner.ScanReport, unavailable []ScanUnavailable) (PolicyResult, bool) {
	if len(unavailable) > 0 {
		switch e.cfg.OnScanError {
		case ScanErrorModeBlock:
			return PolicyResult{
				Action:          ActionBlock,
				Reason:          scanUnavailableReason,
				ScanUnavailable: unavailable,
			}, false
		case ScanErrorModeFailOpen:
			log.Warn().
				Str("artifact", artifact.ID).
				Int("scanner_errors", len(unavailable)).
				Msg("policy: required scanner unavailable, fail_open mode allows verdict aggregation")
		default:
			// A terminal error is permanent for THIS artifact — retrying can
			// never clear it (e.g. version-diff's size guard: the artifact will
			// not shrink). Answering retry_later (HTTP 503 + Retry-After) told
			// clients to come back for a verdict that was structurally
			// predetermined, so pip/npm retried forever and re-downloaded plus
			// re-scanned the artifact on every attempt. Escalate to a definitive
			// block: still fail-closed (the size-evasion guard stays shut), but
			// honest about being permanent. Operators unblock with a policy
			// override or by raising the scanner's limit.
			if hasTerminalError(unavailable) {
				return PolicyResult{
					Action:          ActionBlock,
					Reason:          scanUnavailableReason,
					ScanUnavailable: unavailable,
				}, false
			}
			return PolicyResult{
				Action:          ActionRetryLater,
				Reason:          scanUnavailableReason,
				ScanUnavailable: unavailable,
			}, false
		}
	}

	aggCfg := AggregationConfig{
		MinConfidence:           e.cfg.MinimumConfidence,
		BehavioralMinConfidence: e.cfg.BehavioralMinimumConfidence,
	}
	agg := Aggregate(report.Results, aggCfg)

	var result PolicyResult
	hard := false
	switch {
	case agg.Verdict == scanner.VerdictMalicious:
		result = PolicyResult{Action: ActionBlock, Reason: fmt.Sprintf("verdict %s meets block threshold", agg.Verdict)}
		hard = integrityMalicious(report.Results)
	case agg.Verdict == scanner.VerdictSuspicious:
		result = e.evaluateSuspicious(ctx, artifact, &agg)
	default:
		result = PolicyResult{Action: ActionAllow, Reason: fmt.Sprintf("verdict %s is below action thresholds", agg.Verdict)}
	}
	if len(unavailable) > 0 {
		result.ScanUnavailable = unavailable
	}
	return result, hard
}

// integrityMalicious reports whether an integrity-category scanner (threat
// feed, hash verifier) returned MALICIOUS. Such a block is a hard quarantine.
func integrityMalicious(results []scanner.ScanResult) bool {
	for _, r := range results {
		if r.Verdict == scanner.VerdictMalicious && ScannerCategoryFor(r.ScannerID) == CategoryIntegrity {
			return true
		}
	}
	return false
}

// requiredScannerUnavailable returns the required scanners that errored in the
// report, each tagged with the applied policy mode (quarantine surfaces as the
// retry_later action). Returns nil when no required scanner failed.
func (e *Engine) requiredScannerUnavailable(report scanner.ScanReport) []ScanUnavailable {
	if len(report.Errored) == 0 {
		return nil
	}
	mode := e.cfg.OnScanError
	if mode == "" {
		mode = ScanErrorModeQuarantine
	}
	appliedMode := string(mode)
	if mode == ScanErrorModeQuarantine {
		appliedMode = string(ActionRetryLater)
	}
	out := make([]ScanUnavailable, 0, len(report.Errored))
	for scannerName, err := range report.Errored {
		// The scan engine's own entry (an ecosystem it could not map to any
		// scanner) is always required: it must never pass as a clean,
		// empty report, whatever the operator declared required.
		if scannerName != scanner.EngineScannerName && e.cfg.ScannerCriticality[scannerName] != scanner.CriticalityRequired {
			continue
		}
		kind := scanner.ErrKindRetryable.String()
		if err != nil {
			kind = err.Kind.String()
		}
		entryMode := appliedMode
		// Record the mode actually applied, not the configured default: under
		// quarantine a terminal error blocks rather than retries, and the audit
		// trail must say so. fail_open and block modes are unaffected.
		if kind == terminalErrKind && mode == ScanErrorModeQuarantine {
			entryMode = string(ActionBlock)
		}
		out = append(out, ScanUnavailable{
			Scanner: scannerName,
			Kind:    kind,
			Mode:    entryMode,
		})
	}
	return out
}

// terminalErrKind is the ScanUnavailable.Kind string for a permanent,
// per-artifact scanner failure that retrying cannot fix.
var terminalErrKind = scanner.ErrKindTerminal.String()

// hasTerminalError reports whether any required scanner failed permanently for
// this artifact. Terminal wins over retryable/throttled siblings: if one required
// scanner can never produce a verdict, the artifact can never pass, so there is
// nothing to come back for.
func hasTerminalError(unavailable []ScanUnavailable) bool {
	for _, u := range unavailable {
		if u.Kind == terminalErrKind {
			return true
		}
	}
	return false
}

// EvaluateLicensesOnly checks stored SBOM licenses against the current policy
// without requiring scan results. Designed for the cache-hit serve path where
// a full scan is not performed. Returns ActionBlock when the artifact has a
// license that is blocked by the current policy.
//
// FAIL-CLOSED: returns ActionBlock on DB/resolver errors so that a broken
// metadata lookup cannot silently bypass license enforcement. This is stricter
// than evaluateLicenses() (used on fresh-scan path) which fails open.
func (e *Engine) EvaluateLicensesOnly(ctx context.Context, artifactID string) PolicyResult {
	// Override check runs ahead of the licenseEnabled gate so per-project
	// deny / allow decisions still apply when license enforcement is off.
	// Lookup degrades gracefully (returns false) when the artifacts row is
	// missing or the DB is nil.
	if id, kind, ok := e.lookupOverrideByArtifactID(ctx, artifactID); ok {
		switch kind {
		case OverrideKindDeny:
			return PolicyResult{
				Action: ActionBlock,
				Reason: fmt.Sprintf("project policy override (deny) for %s [override_id=%d]", artifactID, id),
			}
		case OverrideKindAllow:
			return PolicyResult{
				Action: ActionAllow,
				Reason: fmt.Sprintf("policy override: %s", artifactID),
			}
		}
	}

	if !e.licenseEnabled {
		return PolicyResult{Action: ActionAllow}
	}

	// Resolve project from context.
	proj := project.FromContext(ctx)
	projectID := int64(0)
	projectLabel := ""
	if proj != nil {
		projectID = proj.ID
		projectLabel = proj.Label
	}

	pol, err := e.licenseResolver.ResolveForProject(ctx, projectID, projectLabel)
	if err != nil {
		if isContextError(err) {
			// Client disconnected or pipeline timeout — no point issuing
			// a fail-closed block + audit entry for a response nobody
			// will read.
			return PolicyResult{Action: ActionAllow}
		}
		// FAIL-CLOSED: resolver error blocks the request.
		log.Error().Err(err).Int64("project_id", projectID).Str("artifact_id", artifactID).
			Msg("policy: cache-hit license check: resolver error — blocking (fail-closed)")
		return PolicyResult{
			Action:       ActionBlock,
			Reason:       fmt.Sprintf("license: policy resolver error for %s (fail-closed)", artifactID),
			LookupFailed: true,
		}
	}
	if license.IsDisabled(pol) {
		return PolicyResult{Action: ActionAllow}
	}

	// Load licenses from sbom_metadata.
	var licenses []string
	metaFound := false
	if e.sbomStore != nil {
		meta, err := e.sbomStore.GetMetadata(ctx, artifactID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			if isContextError(err) {
				// See resolver branch above — canceled / deadline means
				// the client is gone, don't pollute the audit log.
				return PolicyResult{Action: ActionAllow}
			}
			// FAIL-CLOSED: DB error blocks the request.
			log.Error().Err(err).Str("artifact_id", artifactID).
				Msg("policy: cache-hit license check: metadata read error — blocking (fail-closed)")
			return PolicyResult{
				Action:       ActionBlock,
				Reason:       fmt.Sprintf("license: metadata read error for %s (fail-closed)", artifactID),
				LookupFailed: true,
			}
		}
		if meta != nil {
			licenses = meta.Licenses()
			metaFound = true
		}
	}

	if len(licenses) == 0 {
		r := e.missingLicenseResult(pol, artifactID)
		if r.Action == "" {
			r.Action = ActionAllow
		}
		// Only a missing sbom_metadata row means the licenses were never
		// evaluated; an empty list is an evaluation that found none.
		r.LicenseMetadataMissing = !metaFound
		return r
	}

	decision := e.licenseEval.Evaluate(ctx, pol, licenses)
	switch decision.Action {
	case license.ActionBlock:
		return PolicyResult{Action: ActionBlock, Reason: decision.Reason}
	case license.ActionWarn:
		return PolicyResult{Action: ActionAllow, Warnings: []string{decision.Reason}}
	}
	return PolicyResult{Action: ActionAllow}
}

// missingLicenseResult decides an artifact without any license data (no
// scanner licenses, no sbom_metadata row). The fresh-scan and the cache-hit
// paths share it so both decide alike.
//
// A strict policy — an allowlist, or unknown_action=block — never serves an
// artifact whose license was never evaluated: a missing license is treated
// like an unknown one, which such a policy cannot admit. Every other policy
// applies on_sbom_error (allow | warn | block). The returned Action is
// ActionBlock or empty (allow, possibly with a warning).
func (e *Engine) missingLicenseResult(pol license.Policy, artifactID string) PolicyResult {
	if len(pol.Allowed) > 0 || pol.UnknownAction == license.UnknownBlock {
		return PolicyResult{
			Action: ActionBlock,
			Reason: fmt.Sprintf("license: no license metadata for %s; %s policy admits only known licenses (allowlist or unknown_action=block)", artifactID, pol.Source),
		}
	}
	switch e.OnSBOMError() {
	case license.ActionBlock:
		return PolicyResult{
			Action: ActionBlock,
			Reason: fmt.Sprintf("license: SBOM unavailable for %s, on_sbom_error=block", artifactID),
		}
	case license.ActionWarn:
		return PolicyResult{Warnings: []string{"license: SBOM unavailable — policy check skipped"}}
	}
	return PolicyResult{}
}

// evaluateSuspicious handles SUSPICIOUS verdicts based on the configured policy mode.
func (e *Engine) evaluateSuspicious(ctx context.Context, artifact scanner.Artifact, agg *AggregatedResult) PolicyResult {
	maxSev := agg.MaxEffectiveSeverity()
	suspFindings := agg.SuspiciousFindings()

	// SUSPICIOUS without findings is an anomaly — always quarantine.
	if len(suspFindings) == 0 {
		return PolicyResult{
			Action: ActionQuarantine,
			Reason: "suspicious verdict with no findings — anomaly",
		}
	}

	switch e.Mode() {
	case PolicyModeStrict:
		return PolicyResult{
			Action: ActionQuarantine,
			Reason: fmt.Sprintf("strict mode: verdict SUSPICIOUS (effective severity %s)", maxSev),
		}

	case PolicyModeBalanced:
		if SeverityAtLeastHigh(maxSev) {
			return PolicyResult{
				Action: ActionQuarantine,
				Reason: fmt.Sprintf("balanced mode: effective severity %s >= HIGH", maxSev),
			}
		}
		// MEDIUM severity in balanced mode → AI triage (Phase 3) or degraded fallback.
		if !e.cfg.AITriage.Enabled || e.triageClient == nil {
			// Degraded balanced mode: no AI triage available → quarantine.
			return PolicyResult{
				Action: ActionQuarantine,
				Reason: fmt.Sprintf("balanced mode (degraded): effective severity %s, AI triage disabled", maxSev),
			}
		}
		// Phase 3 will add: cache lookup → AI triage call → result handling.
		// For now, placeholder that will be replaced in Phase 3.
		return e.triageSuspicious(ctx, artifact, agg, maxSev)

	case PolicyModePermissive:
		if SeverityAtLeastHigh(maxSev) {
			return PolicyResult{
				Action: ActionQuarantine,
				Reason: fmt.Sprintf("permissive mode: effective severity %s >= HIGH", maxSev),
			}
		}
		return PolicyResult{
			Action: ActionAllowWithWarning,
			Reason: fmt.Sprintf("permissive mode: effective severity %s allowed with warning", maxSev),
		}

	default:
		// Unknown mode — safe fallback to strict behavior.
		return PolicyResult{
			Action: ActionQuarantine,
			Reason: fmt.Sprintf("unknown mode: verdict SUSPICIOUS, falling back to quarantine"),
		}
	}
}

// evaluateLicenses applies license policy. Returns (result, true) if the
// license policy makes a definitive decision (block or warn with a message);
// returns (zero, false) if the evaluator is disabled / not applicable and the
// caller should continue to verdict aggregation.
//
// Warnings are accumulated on the returned result and flow through to the
// adapter serve path so downstream can emit X-Shieldoo-Warning headers.
//
// Source-of-license design:
//   - Prefer Trivy's pre-extracted ScanResult.Licenses when any scanner
//     populated it. This avoids a DB round-trip on the hot scan path.
//   - Fall back to sbom_metadata.licenses_json when the scan did not emit
//     licenses (e.g. version-diff or cache-hit re-evaluation paths).
//   - If no licenses are available anywhere, apply on_sbom_error policy.
func (e *Engine) evaluateLicenses(ctx context.Context, artifact scanner.Artifact, scanResults []scanner.ScanResult) (PolicyResult, bool) {
	if !e.licenseEnabled {
		return PolicyResult{}, false
	}

	// Resolve project from context (Phase 1 middleware puts it there).
	proj := project.FromContext(ctx)
	projectID := int64(0)
	projectLabel := ""
	if proj != nil {
		projectID = proj.ID
		projectLabel = proj.Label
	}

	pol, err := e.licenseResolver.ResolveForProject(ctx, projectID, projectLabel)
	if err != nil {
		// FAIL-CLOSED, like the cache-hit gate (EvaluateLicensesOnly): without
		// the policy the engine cannot tell a strict project from a lax one.
		log.Error().Err(err).Int64("project_id", projectID).Str("artifact_id", artifact.ID).
			Msg("policy: resolve license policy failed — blocking (fail-closed)")
		return PolicyResult{
			Action:       ActionBlock,
			Reason:       fmt.Sprintf("license: policy resolver error for %s (fail-closed)", artifact.ID),
			LookupFailed: true,
		}, true
	}

	// "disabled" mode for this project → skip.
	if license.IsDisabled(pol) {
		return PolicyResult{}, false
	}

	// Gather licenses: scan results first, then sbom_metadata fallback.
	var licenses []string
	for _, sr := range scanResults {
		if len(sr.Licenses) > 0 {
			licenses = append(licenses, sr.Licenses...)
		}
	}
	if len(licenses) == 0 {
		meta, err := e.sbomStore.GetMetadata(ctx, artifact.ID)
		if err == nil && meta != nil {
			licenses = meta.Licenses()
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			// FAIL-CLOSED, like the cache-hit gate.
			log.Error().Err(err).Str("artifact_id", artifact.ID).
				Msg("policy: sbom metadata read failed — blocking (fail-closed)")
			return PolicyResult{
				Action:       ActionBlock,
				Reason:       fmt.Sprintf("license: metadata read error for %s (fail-closed)", artifact.ID),
				LookupFailed: true,
			}, true
		}
	}

	if len(licenses) == 0 {
		// A block is terminal; a warning is carried forward and the rest of
		// the pipeline still runs.
		r := e.missingLicenseResult(pol, artifact.ID)
		return r, r.Action == ActionBlock
	}

	decision := e.licenseEval.Evaluate(ctx, pol, licenses)
	switch decision.Action {
	case license.ActionBlock:
		return PolicyResult{
			Action: ActionBlock,
			Reason: decision.Reason,
		}, true
	case license.ActionWarn:
		// Non-terminal — attach warning and defer to verdict rules.
		return PolicyResult{
			Warnings: []string{decision.Reason},
		}, false
	}
	return PolicyResult{}, false
}

// isContextError reports whether err originated from the request/pipeline
// context being canceled or hitting its deadline. The cache-hit license
// evaluator treats these as "client gone" (not a real DB/resolver fault)
// so they do not trigger a fail-closed block + audit log entry.
func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// triageSuspicious handles AI triage for balanced mode MEDIUM severity findings.
func (e *Engine) triageSuspicious(ctx context.Context, artifact scanner.Artifact, agg *AggregatedResult, maxSev scanner.Severity) PolicyResult {
	cacheTTL := e.cacheTTL
	if cacheTTL == 0 {
		cacheTTL = 168 * time.Hour // default 7 days
	}

	return EvaluateWithTriage(
		ctx, artifact, agg, maxSev,
		e.triageClient, e.triageCache,
		e.circuitBreaker, e.rateLimiter,
		e.cfg.AITriage.MinConfidence, cacheTTL,
	)
}
