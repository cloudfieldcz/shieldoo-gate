// Package nuget implements a NuGet V3 API proxy adapter.
package nuget

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// Compile-time interface check.
var _ adapter.Adapter = (*NuGetAdapter)(nil)

// NuGetAdapter proxies NuGet V3 API requests and scans .nupkg downloads.
type NuGetAdapter struct {
	db               *config.GateDB
	cache            cache.CacheStore
	scanEngine       *scanner.Engine
	policyEngine     *policy.Engine
	upstreamURL      string // default index base (back-compat; == resolver default)
	resolver         *adapter.UpstreamResolver
	router           http.Handler
	httpClient       *http.Client
	tagMutabilityCfg config.TagMutabilityConfig
}

// NewNuGetAdapter creates and wires a NuGetAdapter.
func NewNuGetAdapter(
	db *config.GateDB,
	cacheStore cache.CacheStore,
	scanEngine *scanner.Engine,
	policyEngine *policy.Engine,
	upstreams config.UpstreamSet,
	tagMutabilityCfg config.TagMutabilityConfig,
) *NuGetAdapter {
	defaultURL := upstreams.DefaultOr("https://api.nuget.org")
	resolver, err := adapter.NewUpstreamResolver("nuget", config.UpstreamSet{
		Default:      defaultURL,
		ExtraIndexes: upstreams.ExtraIndexes,
	})
	if err != nil {
		// Validation happened at config load; a build error here is a programming bug.
		panic(fmt.Sprintf("nuget: building upstream resolver: %v", err))
	}
	a := &NuGetAdapter{
		db:               db,
		cache:            cacheStore,
		scanEngine:       scanEngine,
		policyEngine:     policyEngine,
		upstreamURL:      strings.TrimRight(defaultURL, "/"),
		resolver:         resolver,
		// Redirect-safe client (Phase 2): strips per-index Authorization on a
		// cross-host/scheme redirect so private-feed tokens never leak.
		httpClient:       adapter.NewRedirectSafeClient(5 * time.Minute),
		tagMutabilityCfg: tagMutabilityCfg,
	}
	a.router = a.buildRouter()
	return a
}

// DB exposes the adapter's database handle for tests.
func (a *NuGetAdapter) DB() *config.GateDB { return a.db }

// firstIndexFor recovers the serving index for a download by re-resolving the
// package id (the NuGet flat-container route carries the id, so resolution is
// deterministic). Returns the default index when resolution is empty (a
// scoped-miss download: it then fails on the absent upstream — no public fallback).
func (a *NuGetAdapter) firstIndexFor(id string) adapter.ResolvedIndex {
	if idxs := a.resolver.ResolveForPackage(id); len(idxs) > 0 {
		return idxs[0]
	}
	return adapter.ResolvedIndex{} // default index (Name "", URL "")
}

// Ecosystem implements adapter.Adapter.
func (a *NuGetAdapter) Ecosystem() scanner.Ecosystem { return scanner.EcosystemNuGet }

// HealthCheck implements adapter.Adapter.
func (a *NuGetAdapter) HealthCheck(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.upstreamURL+"/v3/index.json", nil)
	if err != nil {
		return fmt.Errorf("nuget: health check: %w", err)
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("nuget: health check: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("nuget: health check: upstream returned %d", resp.StatusCode)
	}
	return nil
}

// ServeHTTP implements adapter.Adapter (and http.Handler).
func (a *NuGetAdapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.router.ServeHTTP(w, r)
}

// buildRouter creates chi routes for the NuGet V3 API.
func (a *NuGetAdapter) buildRouter() http.Handler {
	r := chi.NewRouter()

	// Service index (NuGet V3 entry point).
	r.Get("/v3/index.json", a.handleServiceIndex)

	// Package registration (metadata).
	r.Get("/v3/registration/{id}/index.json", a.handleRegistration)

	// Flat container — package download.
	// Route: /v3-flatcontainer/{id}/{version}/{id}.{version}.nupkg
	r.Get("/v3-flatcontainer/{id}/{version}/{filename}", a.handleNupkgDownload)

	// Vulnerability index (VulnerabilityInfo resource, used by NuGetAudit).
	// It lists absolute URLs of the vulnerability data pages, so it must be
	// rewritten like the service index or the client fetches them directly
	// from upstream, bypassing the proxy.
	r.Get(vulnerabilityIndexPath, a.handleVulnerabilityIndex)

	// Catch-all for additional NuGet V3 resources (repository-signatures,
	// vulnerability data pages, etc.) — proxy to upstream without scanning.
	// Registration documents under the upstream's own registration hives
	// (/v3/registration5-*/ on nuget.org) also arrive here and are rewritten,
	// see registrationPathPrefix.
	r.Get("/*", a.handlePassthrough)

	return r
}

// registrationPathPrefix matches every registration hive of the default
// upstream. The upstream service index advertises the hives as
// RegistrationsBaseUrl resources; on nuget.org they are
// /v3/registration5-semver1/, /v3/registration5-gz-semver1/ and
// /v3/registration5-gz-semver2/, so the client never asks for the gate's own
// /v3/registration/{id}/index.json route there. The hive name is an upstream
// detail that has changed before (registration3 → registration5), hence a
// prefix instead of a fixed list.
const registrationPathPrefix = "/v3/registration"

// isRegistrationPath reports whether path is a registration document (index,
// page or leaf) of the default upstream. These documents reference their pages,
// leaves and the .nupkg (packageContent) by absolute upstream URL.
func isRegistrationPath(path string) bool {
	return strings.HasPrefix(path, registrationPathPrefix)
}

// vulnerabilityIndexPath is the path of the NuGet VulnerabilityInfo resource
// advertised by the upstream service index.
const vulnerabilityIndexPath = "/v3/vulnerabilities/index.json"

// handleVulnerabilityIndex proxies the NuGet vulnerability index, rewriting the
// absolute upstream URLs of the vulnerability data pages (base/update) to the
// proxy origin. Without the rewrite the NuGet client (NuGetAudit, on by default
// since .NET 8) downloads the pages straight from upstream. Where only the
// proxy is reachable that download fails: restore emits warning NU1900 and
// skips the vulnerability audit (an error only under warnings-as-errors). The
// pages themselves are relayed by handlePassthrough under /v3-vulnerabilities/.
func (a *NuGetAdapter) handleVulnerabilityIndex(w http.ResponseWriter, r *http.Request) {
	a.proxyUpstreamRewrite(w, r, vulnerabilityIndexPath)
}

// handleServiceIndex proxies the NuGet V3 service index, rewriting upstream
// URLs so the NuGet client routes all subsequent requests through the proxy.
// When serving over HTTP, RepositorySignatures resources are stripped because
// the NuGet client requires them to be served over HTTPS (NU1301).
func (a *NuGetAdapter) handleServiceIndex(w http.ResponseWriter, r *http.Request) {
	isHTTPS := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	if isHTTPS {
		a.proxyUpstreamRewrite(w, r, "/v3/index.json")
		return
	}

	// HTTP mode: fetch, rewrite, and strip RepositorySignatures resources.
	target, err := url.JoinPath(a.upstreamURL, "/v3/index.json")
	if err != nil {
		http.Error(w, "bad upstream path", http.StatusInternalServerError)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		http.Error(w, "upstream request error", http.StatusInternalServerError)
		return
	}
	if accept := r.Header.Get("Accept"); accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		http.Error(w, "upstream unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Read one extra byte to distinguish "fits" from "exceeds" so we error out
	// cleanly instead of silently truncating the response body.
	const maxMetadataSize = 200 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataSize+1))
	if err != nil {
		http.Error(w, "failed to read upstream response", http.StatusBadGateway)
		return
	}
	if int64(len(body)) > maxMetadataSize {
		http.Error(w, "upstream metadata exceeds size limit", http.StatusBadGateway)
		return
	}

	// Rewrite upstream URLs to proxy URLs.
	rewritten := strings.ReplaceAll(string(body), a.upstreamURL+"/", "http://"+r.Host+"/")

	// Strip RepositorySignatures resources — NuGet requires HTTPS for them.
	rewritten = stripRepositorySignatures(rewritten)

	for key, vals := range resp.Header {
		if strings.EqualFold(key, "Content-Length") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(key, v)
		}
	}
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(rewritten)))
	w.WriteHeader(resp.StatusCode)
	_, _ = io.WriteString(w, rewritten)
}

// stripRepositorySignatures removes RepositorySignatures resources from a
// NuGet V3 service index JSON. These resources require HTTPS and would cause
// NU1301 errors when the proxy is accessed over plain HTTP.
func stripRepositorySignatures(body string) string {
	var index struct {
		Version   string            `json:"version"`
		Resources []json.RawMessage `json:"resources"`
	}
	if err := json.Unmarshal([]byte(body), &index); err != nil {
		return body // not valid JSON, return as-is
	}

	var filtered []json.RawMessage
	for _, raw := range index.Resources {
		var res struct {
			Type string `json:"@type"`
		}
		if err := json.Unmarshal(raw, &res); err == nil {
			if strings.HasPrefix(res.Type, "RepositorySignatures") {
				continue
			}
		}
		filtered = append(filtered, raw)
	}
	index.Resources = filtered

	out, err := json.Marshal(index)
	if err != nil {
		return body
	}
	return string(out)
}

// handleRegistration proxies package registration (metadata) responses,
// rewriting upstream URLs so flat-container downloads go through the proxy.
func (a *NuGetAdapter) handleRegistration(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := adapter.ValidatePackageName(id); err != nil {
		adapter.WriteJSONError(w, http.StatusBadRequest, adapter.ErrorResponse{
			Error:  "invalid package id",
			Reason: err.Error(),
		})
		return
	}
	// NuGet ids are case-insensitive: key everything (typosquat block rows,
	// audit, upstream path) on the canonical lowercase id (issue #406).
	id = scanner.CanonicalPackageName(scanner.EcosystemNuGet, id)
	// Pre-scan for typosquatting BEFORE contacting upstream.
	if a.blockIfTyposquat(w, r, id, "") {
		return
	}

	// Fan out across the resolved indexes (ordered fallback + glob scoping).
	// The DEFAULT index keeps the legacy serving-origin rewrite (byte-identical);
	// extra indexes additionally FAIL CLOSED if any download/sub-page URL still
	// points at a foreign host after the rewrite (would bypass scanning).
	path := "/v3/registration/" + id + "/index.json"
	for _, idx := range a.resolver.ResolveForPackage(id) {
		served, err := a.tryServeRegistration(w, r, idx, path)
		if err != nil {
			a.resolver.ObserveProbe(idx.Name, "error")
			continue
		}
		if served {
			a.resolver.ObserveProbe(idx.Name, "hit")
			return
		}
		a.resolver.ObserveProbe(idx.Name, "miss")
	}

	// Nothing served. A claimed-namespace miss → hard 404 (no fallback) + audit.
	if claimants := a.resolver.ClaimingIndexNames(id); len(claimants) > 0 {
		a.resolver.ObserveScopedMiss()
		eco := adapter.NamespacedEcosystem(string(scanner.EcosystemNuGet), claimants[0])
		md, _ := json.Marshal(map[string]any{"claiming_indexes": claimants})
		_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
			EventType:    model.EventBlocked,
			ArtifactID:   fmt.Sprintf("%s:%s:*", eco, id),
			ClientIP:     r.RemoteAddr,
			UserAgent:    r.UserAgent(),
			Reason:       "scoped private-index package not found on any claiming index (no public fallback)",
			MetadataJSON: string(md),
		})
	}
	adapter.WriteJSONError(w, http.StatusNotFound, adapter.ErrorResponse{Error: "not found", Artifact: id})
}

// tryServeRegistration fetches one index's registration document. Returns
// (true,nil) when served (200, rewritten + relayed); (false,nil) on 404;
// (false,err) on transport / non-200 / read error. DEFAULT index: legacy
// serving-origin string replace (byte-identical). EXTRA index: string-replace
// the serving origin to the proxy origin, THEN AssertNoForeignNuGetDownloadURLs
// — a surviving foreign packageContent/@id host FAILS CLOSED (502).
func (a *NuGetAdapter) tryServeRegistration(w http.ResponseWriter, r *http.Request, idx adapter.ResolvedIndex, path string) (bool, error) {
	target := strings.TrimRight(idx.URL, "/") + path
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		return false, err
	}
	if accept := r.Header.Get("Accept"); accept != "" {
		req.Header.Set("Accept", accept)
	}
	if h := a.resolver.AuthHeader(idx); h != "" {
		req.Header.Set("Authorization", h)
	}
	resp, err := a.resolver.Client().Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("nuget: index %q returned %d", idx.Name, resp.StatusCode)
	}

	const maxMetadataSize = 200 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataSize+1))
	if err != nil {
		return false, err
	}
	if int64(len(body)) > maxMetadataSize {
		return false, fmt.Errorf("nuget: index %q metadata exceeds size limit", idx.Name)
	}

	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	proxyOrigin := scheme + "://" + r.Host
	servingOrigin := strings.TrimRight(idx.URL, "/")
	rewritten := strings.ReplaceAll(string(body), servingOrigin+"/", proxyOrigin+"/")

	if idx.Name == "" {
		// DEFAULT index: relay all headers, no fail-closed parse (byte-identical path).
		for key, vals := range resp.Header {
			if strings.EqualFold(key, "Content-Length") {
				continue
			}
			for _, v := range vals {
				w.Header().Add(key, v)
			}
		}
	} else {
		// EXTRA index: fail closed on any surviving foreign download/sub-page URL.
		if err := adapter.AssertNoForeignNuGetDownloadURLs([]byte(rewritten), r.Host); err != nil {
			log.Error().Err(err).Str("index", idx.Name).Msg("SECURITY: nuget registration rewrite incomplete, refusing to serve")
			http.Error(w, "upstream metadata could not be safely rewritten", http.StatusBadGateway)
			return true, nil
		}
		// Allowlist relay only (low-trust upstream).
		for _, h := range []string{"Content-Type", "ETag", "Last-Modified"} {
			if v := resp.Header.Get(h); v != "" {
				w.Header().Set(h, v)
			}
		}
	}
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(rewritten)))
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, rewritten)
	return true, nil
}

// handlePassthrough proxies unrecognized NuGet API paths to upstream.
// This handles ancillary resources like repository-signatures, vulnerability
// data pages, and other V3 endpoints that don't need scanning. The response
// body is relayed verbatim, with one exception: registration documents (see
// isRegistrationPath) embed absolute upstream URLs and are rewritten to the
// proxy origin. Any other document that embeds absolute upstream URLs needs
// its own rewriting route (see handleVulnerabilityIndex).
// Only paths starting with known NuGet V3 prefixes are allowed.
func (a *NuGetAdapter) handlePassthrough(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	allowed := strings.HasPrefix(path, "/v3/") ||
		strings.HasPrefix(path, "/v3-flatcontainer/") ||
		strings.HasPrefix(path, "/v3-index/") ||
		strings.HasPrefix(path, "/v3-vulnerabilities/")
	if !allowed {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// Defense-in-depth: the passthrough relays WITHOUT scanning. A .nupkg must only
	// ever be served via the scanned /v3-flatcontainer/{id}/{version}/{filename}
	// route, never here — refuse it so a crafted packageContent path (issue #32
	// security review) can never reach an artifact through the unscanned relay.
	if strings.HasSuffix(strings.ToLower(path), ".nupkg") {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// Registration index, pages and leaves list their sub-pages (@id) and the
	// package download (packageContent) by absolute upstream URL. Relayed
	// verbatim, the client follows them straight to upstream: metadata requests
	// fail where only the proxy is reachable (dotnet tool restore reads the
	// registration pages), and a client that downloads via packageContent
	// fetches the .nupkg from upstream directly, unscanned.
	if isRegistrationPath(path) {
		a.proxyUpstreamRewrite(w, r, path)
		return
	}
	a.proxyUpstream(w, r, path)
}

// handleNupkgDownload runs the scan pipeline for .nupkg files.
func (a *NuGetAdapter) handleNupkgDownload(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	version := chi.URLParam(r, "version")
	filename := chi.URLParam(r, "filename")

	if err := adapter.ValidatePackageName(id); err != nil {
		adapter.WriteJSONError(w, http.StatusBadRequest, adapter.ErrorResponse{
			Error:  "invalid package id",
			Reason: err.Error(),
		})
		return
	}
	if err := adapter.ValidateVersion(version); err != nil {
		adapter.WriteJSONError(w, http.StatusBadRequest, adapter.ErrorResponse{
			Error:  "invalid version",
			Reason: err.Error(),
		})
		return
	}

	// NuGet ids and versions are case-insensitive. Canonicalise both at the
	// boundary so every spelling shares one artifact ID — and so one verdict,
	// one cache entry and one (manual / threat-feed) quarantine — and so
	// version-scoped overrides match (issue #406). The flat container serves
	// `{lower-id}/{lower-version}/{lower-id}.{lower-version}.nupkg`, so the
	// upstream request uses the same canonical form.
	id = scanner.CanonicalPackageName(scanner.EcosystemNuGet, id)
	version = scanner.CanonicalVersion(scanner.EcosystemNuGet, version)
	// This route scans and serves exactly the package archive. Any other
	// filename (.nuspec, .snupkg, another id or version) is refused rather
	// than silently answered with the .nupkg bytes.
	if asciiLower(filename) != id+"."+version+".nupkg" {
		adapter.WriteJSONError(w, http.StatusNotFound, adapter.ErrorResponse{
			Error:  "not found",
			Reason: "only {id}.{version}.nupkg is served from the flat container",
		})
		return
	}
	// `1.0`, `1.0.0.0` and `01.0.0` are the same NuGet version as `1.0.0` but
	// would get separate artifact IDs and so miss a quarantine or a
	// version-scoped override on `1.0.0`. NuGet clients always request the
	// normalised form; refuse everything else (fail closed).
	if !isNormalizedNuGetVersion(version) {
		adapter.WriteJSONError(w, http.StatusNotFound, adapter.ErrorResponse{
			Error:  "not found",
			Reason: "version is not in NuGet normalised form",
		})
		return
	}
	filename = id + "." + version + ".nupkg"

	// Pre-scan for typosquatting BEFORE contacting upstream.
	if a.blockIfTyposquat(w, r, id, version) {
		return
	}

	idx := a.firstIndexFor(id)
	upstreamURL := strings.TrimRight(idx.URL, "/") + "/v3-flatcontainer/" + id + "/" + version + "/" + filename
	a.downloadScanServe(w, r, upstreamURL, id, version, idx)
}

// blockIfTyposquat runs the typosquat pre-scan and returns true if the
// request was blocked (response already written). Returns false if the
// package id is clean, the scanner is not available, or an active policy
// override permits the package through. Pass version="" for name-only
// pre-scans (registration metadata); pass the real version on .nupkg
// requests so version-scoped overrides match.
func (a *NuGetAdapter) blockIfTyposquat(w http.ResponseWriter, r *http.Request, pkgID, version string) bool {
	result, ok := a.scanEngine.PreScanTyposquat(r.Context(), pkgID, scanner.EcosystemNuGet)
	if !ok {
		return false
	}
	if result.Verdict != scanner.VerdictSuspicious && result.Verdict != scanner.VerdictMalicious {
		return false
	}

	// Synthetic typosquat rows always carry version="*" — override scope is
	// package-wide because typosquat detection is name-based.
	artifactID := fmt.Sprintf("%s:%s:%s", string(scanner.EcosystemNuGet), pkgID, adapter.TyposquatPlaceholderVersion)

	// Detached audit context — request may cancel mid-flight but audit-log
	// writes must still land. Mirrors policy.hasDBOverride rationale.
	auditCtx, auditCancel := adapter.DetachedAuditContext(r.Context(), 5*time.Second)
	defer auditCancel()

	// Active policy override allows the request through.
	if a.policyEngine != nil {
		if overrideID, hasOverride := a.policyEngine.HasOverride(r.Context(), scanner.EcosystemNuGet, pkgID, version); hasOverride {
			log.Info().Str("artifact", artifactID).Str("verdict", string(result.Verdict)).
				Int64("override_id", overrideID).
				Msg("typosquat pre-scan: allowed by policy override")
			_ = adapter.WriteAuditLogCtx(auditCtx, a.db, model.AuditEntry{
				EventType:    model.EventServed,
				ArtifactID:   artifactID,
				ClientIP:     r.RemoteAddr,
				UserAgent:    r.UserAgent(),
				Reason:       "typosquat pre-scan overridden",
				MetadataJSON: fmt.Sprintf(`{"override_id":%d}`, overrideID),
			})
			return false
		}
	}

	log.Warn().Str("artifact", artifactID).Str("verdict", string(result.Verdict)).
		Float32("confidence", result.Confidence).Msg("typosquat pre-scan: blocked before upstream fetch")

	// Persist a synthetic artifact + status + scan_results so the block is
	// visible in the Artifacts pane and overridable from there.
	if err := adapter.PersistTyposquatBlock(a.db, artifactID, scanner.EcosystemNuGet, pkgID, result, time.Now().UTC()); err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Msg("typosquat pre-scan: failed to persist block record")
	}

	// Public 403 response: keep the reason generic so we don't leak which
	// popular package the seed flagged us against. The full description still
	// lands in scan_results.findings_json and audit_log.reason for admins.
	adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
		Error:    "blocked",
		Artifact: artifactID,
		Reason:   "typosquatting detected",
	})
	_ = adapter.WriteAuditLogCtx(auditCtx, a.db, model.AuditEntry{
		EventType:  model.EventBlocked,
		ArtifactID: artifactID,
		ClientIP:   r.RemoteAddr,
		UserAgent:  r.UserAgent(),
		Reason:     typosquatBlockReason(result),
	})
	return true
}

// typosquatBlockReason returns the rich admin-only description used in audit
// log entries — keeps the popular-package name in the audit trail while the
// public 403 response stays generic.
func typosquatBlockReason(result scanner.ScanResult) string {
	if len(result.Findings) > 0 {
		return "typosquat pre-scan: " + result.Findings[0].Description
	}
	return "typosquat pre-scan: " + string(result.Verdict)
}

// downloadScanServe is the core scan pipeline for .nupkg packages. idx is the
// serving index recovered by re-resolution; its name namespaces the artifact ID
// (eco__<index>) and its auth header is attached to the upstream download.
func (a *NuGetAdapter) downloadScanServe(w http.ResponseWriter, r *http.Request, upstreamURL, pkgID, version string, idx adapter.ResolvedIndex) {
	ctx := r.Context()
	eco := adapter.NamespacedEcosystem(string(scanner.EcosystemNuGet), idx.Name)
	// Callers pass the canonical id/version; CanonicalArtifactID is a no-op
	// then and keeps the ID canonical should a new caller forget.
	artifactID := scanner.CanonicalArtifactID(scanner.Ecosystem(eco), pkgID, version)
	authHeader := a.resolver.AuthHeader(idx)

	// 1. Check cache.
	cachedPath, cacheErr := a.cache.Get(ctx, artifactID)
	if cacheErr == nil {
		// Fail closed: refuse to serve if we cannot verify artifact status.
		status, err := adapter.GetArtifactStatus(a.db, artifactID)
		if err != nil {
			log.Error().Err(err).Str("artifact", artifactID).Msg("failed to check artifact status, refusing to serve")
			http.Error(w, "internal error checking artifact status", http.StatusServiceUnavailable)
			return
		}
		if adapter.QuarantineBlocks(r.Context(), a.db, a.policyEngine, artifactID, status) {
			adapter.RefuseCachedHit(w, r, a.db, a.policyEngine, artifactID, status)
			return
		}
		// SHA256 integrity verification — FAIL-CLOSED. Unlocked cache hit:
		// a mismatch is re-checked under the artifact lock (#416).
		var integrityErr error
		if cachedPath, integrityErr = adapter.VerifyCacheHitIntegrity(ctx, a.db, a.cache, artifactID, cachedPath); integrityErr != nil {
			log.Error().Err(integrityErr).Str("artifact", artifactID).Msg("SECURITY: cache integrity violation")
			adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
				Error:    "integrity_violation",
				Artifact: artifactID,
				Reason:   "cached artifact integrity check failed",
			})
			return
		}
		// Tag mutability check on cache hit.
		if adapter.HandleTagMutability(ctx, a.tagMutabilityCfg, a.db, a.httpClient,
			string(scanner.EcosystemNuGet), pkgID, version, artifactID, upstreamURL, r, w) {
			return
		}
		if adapter.CheckCacheHitLicensePolicy(w, r.Context(), a.policyEngine, a.db, artifactID) {
			return
		}
		log.Info().Str("artifact", artifactID).Str("client", r.RemoteAddr).Msg("nuget: serving from cache")
		adapter.UpdateLastAccessedAt(a.db, artifactID)
		http.ServeFile(w, r, cachedPath)
		_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
			EventType:  model.EventServed,
			ArtifactID: artifactID,
			ClientIP:   r.RemoteAddr,
			UserAgent:  r.UserAgent(),
		})
		// Trigger async sandbox scan (non-blocking).
		adapter.TriggerAsyncScan(r.Context(), scanner.Artifact{
			ID: artifactID, Ecosystem: scanner.Ecosystem(eco), Name: pkgID, Version: version, LocalPath: cachedPath,
		}, cachedPath, a.db, a.policyEngine)
		return
	}

	// 2. Acquire per-artifact lock to prevent concurrent download/scan races.
	unlock := adapter.ArtifactLocker.Lock(artifactID)
	defer unlock()

	// Detach from the HTTP request context — see PyPI adapter for rationale.
	pctx, pcancel := adapter.PipelineContextFrom(r.Context())
	defer pcancel()

	// Re-check cache after acquiring lock.
	if cachedPath, err := a.cache.Get(pctx, artifactID); err == nil {
		status, err := adapter.GetArtifactStatus(a.db, artifactID)
		if err != nil {
			log.Error().Err(err).Str("artifact", artifactID).Msg("failed to check artifact status, refusing to serve")
			http.Error(w, "internal error checking artifact status", http.StatusServiceUnavailable)
			return
		}
		if adapter.QuarantineBlocks(r.Context(), a.db, a.policyEngine, artifactID, status) {
			adapter.RefuseCachedHit(w, r, a.db, a.policyEngine, artifactID, status)
			return
		}
		// SHA256 integrity verification on race-condition cache hit.
		if err := adapter.VerifyCacheIntegrity(a.db, artifactID, cachedPath); err != nil {
			log.Error().Err(err).Str("artifact", artifactID).Msg("SECURITY: cache integrity violation (post-lock)")
			adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
				Error:    "integrity_violation",
				Artifact: artifactID,
				Reason:   "cached artifact integrity check failed",
			})
			return
		}
		if adapter.CheckCacheHitLicensePolicy(w, r.Context(), a.policyEngine, a.db, artifactID) {
			return
		}
		http.ServeFile(w, r, cachedPath)
		return
	}

	// A hard quarantine blocks every project, also on a cache miss (ADR-023).
	if adapter.RefuseHardQuarantine(w, r, a.db, artifactID) {
		return
	}

	// 3. Download (with per-index auth, if the serving index is authenticated).
	tmpPath, size, sha, err := downloadToTempAuthed(pctx, upstreamURL, authHeader, a.httpClient)
	if err != nil {
		http.Error(w, "failed to fetch upstream package", http.StatusBadGateway)
		return
	}
	defer os.Remove(tmpPath)

	// Upstream integrity check — detect content mutation for known artifacts.
	if err := adapter.VerifyUpstreamIntegrity(a.db, artifactID, sha); err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Msg("SECURITY: upstream content mutation detected")
		adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
			Error:    "integrity_violation",
			Artifact: artifactID,
			Reason:   "upstream content changed since last scan — artifact quarantined, admin must delete and re-approve",
		})
		return
	}

	// 3. Build scanner artifact. Ecosystem carries the namespaced segment
	// (nuget__<index>) so the persisted artifact row + cache isolate per index,
	// matching the PyPI reference (the artifact ID already encodes it).
	scanArtifact := scanner.Artifact{
		ID:          artifactID,
		Ecosystem:   scanner.Ecosystem(eco),
		Name:        pkgID,
		Version:     version,
		LocalPath:   tmpPath,
		Filename:    pkgID + "." + version + ".nupkg",
		SHA256:      sha,
		SizeBytes:   size,
		UpstreamURL: upstreamURL,
	}

	// 4. Scan.
	log.Info().Str("artifact", artifactID).Str("client", r.RemoteAddr).Msg("nuget: starting scan pipeline")
	scanReport, _ := a.scanEngine.ScanAll(pctx, scanArtifact)
	scanResults := scanReport.Results

	// 5. Policy.
	policyResult := a.policyEngine.EvaluateReport(pctx, scanArtifact, scanReport)
	// Shared status comes from the base verdict, never from an override (ADR-023).
	sharedStatus, sharedReason, sharedAt := adapter.SharedStatus(policyResult, time.Now().UTC())
	adapter.AuditServedUnderOverride(r.Context(), a.db, artifactID, policyResult)
	if len(policyResult.ScanUnavailable) > 0 {
		adapter.AuditScanUnavailable(r.Context(), a.db, policyResult, artifactID, "pull", r.RemoteAddr, r.UserAgent())
	}

	// 6. Act.
	switch policyResult.Action {
	case policy.ActionRetryLater:
		adapter.WriteRetryLater(w, artifactID, policyResult.Reason, a.policyEngine.RetryAfter())
		return

	case policy.ActionBlock:
		_ = a.persistArtifact(artifactID, scanArtifact, sharedStatus, sharedReason, sharedAt, scanResults)
		_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
			EventType:  model.EventBlocked,
			ArtifactID: artifactID,
			ClientIP:   r.RemoteAddr,
			UserAgent:  r.UserAgent(),
			Reason:     policyResult.Reason,
		})
		adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
			Error:    "blocked",
			Artifact: artifactID,
			Reason:   policyResult.Reason,
		})
		return

	case policy.ActionQuarantine:
		_ = a.persistArtifact(artifactID, scanArtifact, sharedStatus, sharedReason, sharedAt, scanResults)
		_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
			EventType:  model.EventQuarantined,
			ArtifactID: artifactID,
			ClientIP:   r.RemoteAddr,
			UserAgent:  r.UserAgent(),
			Reason:     policyResult.Reason,
		})
		adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
			Error:    "quarantined",
			Artifact: artifactID,
			Reason:   policyResult.Reason,
		})
		return

	case policy.ActionAllowWithWarning:
		if err := a.cache.Put(pctx, scanArtifact, tmpPath); err != nil {
			log.Warn().Err(err).Str("artifact", scanArtifact.ID).Msg("nuget: cache put failed; artifact will be re-fetched and re-scanned on next request")
		}
		_ = a.persistArtifact(artifactID, scanArtifact, sharedStatus, sharedReason, sharedAt, scanResults)
		_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
			EventType:  model.EventAllowedWithWarning,
			ArtifactID: artifactID,
			ClientIP:   r.RemoteAddr,
			UserAgent:  r.UserAgent(),
			Reason:     policyResult.Reason,
		})
		w.Header().Set("X-Shieldoo-Warning", "MEDIUM vulnerability detected; see admin dashboard for details")
		http.ServeFile(w, r, tmpPath)
		adapter.TriggerAsyncScan(r.Context(), scanArtifact, tmpPath, a.db, a.policyEngine)
		adapter.TriggerAsyncSBOMWrite(r.Context(), artifactID, scanResults)
		return
	}

	// 7. Allow.
	if err := a.cache.Put(pctx, scanArtifact, tmpPath); err != nil {
		log.Warn().Err(err).Str("artifact", scanArtifact.ID).Msg("nuget: cache put failed; artifact will be re-fetched and re-scanned on next request")
	}
	_ = a.persistArtifact(artifactID, scanArtifact, sharedStatus, sharedReason, sharedAt, scanResults)
	adapter.ApplyPolicyWarnings(w, r.Context(), a.db, artifactID, policyResult.Warnings)
	_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
		EventType:  model.EventServed,
		ArtifactID: artifactID,
		ClientIP:   r.RemoteAddr,
		UserAgent:  r.UserAgent(),
	})
	http.ServeFile(w, r, tmpPath)

	// Trigger async sandbox scan (non-blocking).
	adapter.TriggerAsyncScan(r.Context(), scanArtifact, tmpPath, a.db, a.policyEngine)
	adapter.TriggerAsyncSBOMWrite(r.Context(), artifactID, scanResults)
}

// persistArtifact writes artifact, status, and scan results to the DB.
func (a *NuGetAdapter) persistArtifact(
	artifactID string,
	sa scanner.Artifact,
	status model.Status,
	quarantineReason string,
	quarantinedAt *time.Time,
	scanResults []scanner.ScanResult,
) error {
	now := time.Now().UTC()
	art := model.Artifact{
		Ecosystem:      string(sa.Ecosystem),
		Name:           sa.Name,
		Version:        sa.Version,
		UpstreamURL:    sa.UpstreamURL,
		SHA256:         sa.SHA256,
		SizeBytes:      sa.SizeBytes,
		CachedAt:       now,
		LastAccessedAt: now,
		StoragePath:    sa.LocalPath,
	}
	artStatus := model.ArtifactStatus{
		ArtifactID:       artifactID,
		Status:           status,
		QuarantineReason: quarantineReason,
		QuarantinedAt:    quarantinedAt,
	}
	if err := adapter.InsertArtifact(a.db, artifactID, art, artStatus); err != nil {
		return err
	}
	return adapter.InsertScanResults(a.db, artifactID, scanResults)
}

// proxyUpstream forwards a GET request to the upstream and relays the response.
func (a *NuGetAdapter) proxyUpstream(w http.ResponseWriter, r *http.Request, path string) {
	target, err := url.JoinPath(a.upstreamURL, path)
	if err != nil {
		http.Error(w, "bad upstream path", http.StatusInternalServerError)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		http.Error(w, "upstream request error", http.StatusInternalServerError)
		return
	}
	if accept := r.Header.Get("Accept"); accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		http.Error(w, "upstream unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for key, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(key, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// proxyUpstreamRewrite fetches the upstream response and rewrites all
// occurrences of the upstream base URL with the proxy's own base URL
// (http://{r.Host}). This ensures that absolute URLs embedded in JSON
// responses (e.g. the NuGet V3 service index or registration pages) point
// back through the proxy so that package downloads are routed through the
// scan pipeline.
func (a *NuGetAdapter) proxyUpstreamRewrite(w http.ResponseWriter, r *http.Request, path string) {
	target, err := url.JoinPath(a.upstreamURL, path)
	if err != nil {
		http.Error(w, "bad upstream path", http.StatusInternalServerError)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		http.Error(w, "upstream request error", http.StatusInternalServerError)
		return
	}
	if accept := r.Header.Get("Accept"); accept != "" {
		req.Header.Set("Accept", accept)
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		http.Error(w, "upstream unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Cap metadata responses at 200 MB to prevent DoS from malicious upstreams.
	// Read one extra byte to distinguish "fits" from "exceeds" so we error out
	// cleanly instead of silently truncating the response body.
	const maxMetadataSize = 200 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataSize+1))
	if err != nil {
		http.Error(w, "failed to read upstream response", http.StatusBadGateway)
		return
	}
	if int64(len(body)) > maxMetadataSize {
		http.Error(w, "upstream metadata exceeds size limit", http.StatusBadGateway)
		return
	}

	// Replace upstream base URL with the proxy's own URL so that all
	// discovery URLs in service index and registration responses resolve
	// through the proxy rather than hitting api.nuget.org directly.
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	rewritten := strings.ReplaceAll(string(body), a.upstreamURL+"/", scheme+"://"+r.Host+"/")

	for key, vals := range resp.Header {
		if isStaleAfterRewrite(key) {
			continue
		}
		for _, v := range vals {
			w.Header().Add(key, v)
		}
	}
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(rewritten)))
	w.WriteHeader(resp.StatusCode)
	_, _ = io.WriteString(w, rewritten)
}

// isStaleAfterRewrite reports whether an upstream response header describes
// the original body bytes and must not be relayed with a rewritten body.
// nuget.org serves its gzip registration hives with Content-MD5 (a digest of
// the compressed blob) and Accept-Ranges. Content-Encoding needs no entry: the
// upstream request sets no Accept-Encoding, so the Go transport negotiates gzip
// itself, hands over the decoded body and removes that header.
func isStaleAfterRewrite(key string) bool {
	switch http.CanonicalHeaderKey(key) {
	case "Content-Length", "Content-Md5", "Accept-Ranges":
		return true
	}
	return false
}

// downloadToTempAuthed downloads url to a temp file, returning (path, size,
// sha256hex, error). When authHeader is non-empty it is sent as the
// Authorization header (per-index private-feed credential); the client must be
// redirect-safe so the header is stripped on a cross-host/scheme redirect.
func downloadToTempAuthed(ctx context.Context, rawURL, authHeader string, client *http.Client) (string, int64, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", 0, "", fmt.Errorf("nuget: download: building request: %w", err)
	}
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, "", fmt.Errorf("nuget: download: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", 0, "", fmt.Errorf("nuget: download: upstream returned %d", resp.StatusCode)
	}

	tmp, err := os.CreateTemp("", "shieldoo-gate-nuget-*.tmp")
	if err != nil {
		return "", 0, "", fmt.Errorf("nuget: download: creating temp file: %w", err)
	}
	defer tmp.Close()

	h := sha256.New()
	mw := io.MultiWriter(tmp, h)
	// Cap artifact download at 2 GB to prevent disk exhaustion from malicious upstreams.
	const maxArtifactSize int64 = 2 << 30
	size, err := io.Copy(mw, io.LimitReader(resp.Body, maxArtifactSize))
	if err != nil {
		os.Remove(tmp.Name())
		return "", 0, "", fmt.Errorf("nuget: download: writing temp file: %w", err)
	}
	return tmp.Name(), size, hex.EncodeToString(h.Sum(nil)), nil
}

// asciiLower folds ASCII A-Z only (same rule as scanner.CanonicalPackageName).
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// isNormalizedNuGetVersion reports whether v is a NuGet normalised version
// as the flat container addresses it: 3 or 4 numeric parts without leading
// zeros, a 4th part only when it is not 0, an optional non-empty pre-release
// label after the first '-', and no build metadata.
func isNormalizedNuGetVersion(v string) bool {
	core, pre, hasPre := strings.Cut(v, "-")
	if hasPre && pre == "" {
		return false
	}
	if strings.Contains(v, "+") {
		return false
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 && len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || (len(p) > 1 && p[0] == '0') {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	if len(parts) == 4 && parts[3] == "0" {
		return false
	}
	return true
}
