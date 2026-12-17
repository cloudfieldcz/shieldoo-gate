// Package docker implements a read-only OCI Distribution Spec pull proxy adapter.
package docker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// Compile-time interface check.
var _ adapter.Adapter = (*DockerAdapter)(nil)

// DockerAdapter proxies OCI Distribution Spec read-only pull requests to an
// upstream registry (e.g. Docker Hub, GHCR, private registry).
//
// Manifests are scanned via Trivy before being served. Blobs are passed
// through directly since scanning happens at the manifest/image level.
type DockerAdapter struct {
	db          *config.GateDB
	cache       cache.CacheStore
	scanEngine  *scanner.Engine
	policyEng   *policy.Engine
	resolver    *RegistryResolver
	cfg         config.DockerUpstreamConfig
	router      http.Handler
	httpClient  *http.Client
	tokenExch   *tokenExchanger
	blobStore   *BlobStore
	pushHandler *pushHandler
}

// NewDockerAdapter creates and wires a DockerAdapter.
// If cfg.Push.Enabled, push support is initialized with a durable BlobStore over
// the supplied blobBackend (the runtime's configured storage target) under the
// "docker-push" key namespace — NOT a /tmp directory.
func NewDockerAdapter(
	db *config.GateDB,
	cacheStore cache.CacheStore,
	blobBackend cache.BlobStore,
	scanEngine *scanner.Engine,
	policyEngine *policy.Engine,
	cfg config.DockerUpstreamConfig,
) *DockerAdapter {
	httpClient := adapter.NewProxyHTTPClient(10 * time.Minute)
	a := &DockerAdapter{
		db:         db,
		cache:      cacheStore,
		scanEngine: scanEngine,
		policyEng:  policyEngine,
		resolver:   NewRegistryResolver(cfg),
		cfg:        cfg,
		httpClient: httpClient,
		tokenExch:  newTokenExchanger(httpClient),
	}
	if cfg.Push.Enabled {
		a.blobStore = NewBlobStore(blobBackend, "docker-push")
		a.pushHandler = newPushHandler(a.blobStore, db)
	}
	a.router = a.buildRouter()
	return a
}

// NewDockerAdapterWithPush creates a DockerAdapter with push support enabled.
// The blobStore is used for storing pushed image blobs locally.
func NewDockerAdapterWithPush(
	db *config.GateDB,
	cacheStore cache.CacheStore,
	scanEngine *scanner.Engine,
	policyEngine *policy.Engine,
	cfg config.DockerUpstreamConfig,
	blobStore *BlobStore,
) *DockerAdapter {
	httpClient := adapter.NewProxyHTTPClient(10 * time.Minute)
	a := &DockerAdapter{
		db:         db,
		cache:      cacheStore,
		scanEngine: scanEngine,
		policyEng:  policyEngine,
		resolver:   NewRegistryResolver(cfg),
		cfg:        cfg,
		httpClient: httpClient,
		tokenExch:  newTokenExchanger(httpClient),
		blobStore:  blobStore,
	}
	if cfg.Push.Enabled && blobStore != nil {
		a.pushHandler = newPushHandler(blobStore, db)
	}
	a.router = a.buildRouter()
	return a
}

// Ecosystem implements adapter.Adapter.
func (a *DockerAdapter) Ecosystem() scanner.Ecosystem { return scanner.EcosystemDocker }

// HealthCheck implements adapter.Adapter.
func (a *DockerAdapter) HealthCheck(ctx context.Context) error {
	defaultURL := a.cfg.DefaultRegistry
	if defaultURL == "" {
		defaultURL = "https://registry-1.docker.io"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, defaultURL+"/v2/", nil)
	if err != nil {
		return fmt.Errorf("docker: health check: %w", err)
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("docker: health check: %w", err)
	}
	resp.Body.Close()
	// Docker registries return 200 or 401 (auth required) on /v2/ — both indicate the service is up.
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("docker: health check: upstream returned %d", resp.StatusCode)
	}
	return nil
}

// ServeHTTP implements adapter.Adapter (and http.Handler).
func (a *DockerAdapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.router.ServeHTTP(w, r)
}

// buildRouter creates chi routes for the OCI Distribution Spec v2 API.
func (a *DockerAdapter) buildRouter() http.Handler {
	r := chi.NewRouter()

	// OCI v2 API version check.
	r.Get("/v2/", a.handleV2Check)

	// Manifests and blobs — image names can contain slashes (multi-component
	// names like "library/nginx" or "org/team/image"). We use a catch-all
	// route and parse the path manually.
	r.Get("/v2/*", a.handleV2Wildcard)

	// Push routes (POST/PUT/PATCH for uploads, HEAD for blob existence checks).
	r.Post("/v2/*", a.handleV2WildcardWrite)
	r.Put("/v2/*", a.handleV2WildcardWrite)
	r.Patch("/v2/*", a.handleV2WildcardWrite)
	r.Head("/v2/*", a.handleV2WildcardHead)

	return r
}

// handleV2Check responds with the Docker-Distribution-API-Version header as
// required by the OCI Distribution Spec. Responds locally without proxying.
func (a *DockerAdapter) handleV2Check(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	w.WriteHeader(http.StatusOK)
}

// handleV2Wildcard routes /v2/* requests to manifests or blobs handlers.
// It parses the path manually because OCI image names can contain slashes.
//
// Expected path forms:
//   - /v2/{name}/manifests/{ref}
//   - /v2/{name}/blobs/{digest}
//   - /v2/{name}/tags/list
func (a *DockerAdapter) handleV2Wildcard(w http.ResponseWriter, r *http.Request) {
	// chi wildcard gives us everything after /v2/
	wildcardPath := chi.URLParam(r, "*")

	// Try to match /manifests/ or /blobs/ as the last two-segment suffix.
	manifestsIdx := strings.LastIndex(wildcardPath, "/manifests/")
	blobsIdx := strings.LastIndex(wildcardPath, "/blobs/")

	switch {
	// The tag-list suffix is fixed, so the image name is everything before it.
	// Checked first: the suffix is unambiguous, while a repository could in
	// principle be named ".../manifests"/".../blobs".
	case strings.HasSuffix(wildcardPath, "/tags/list"):
		a.handleTagsList(w, r, strings.TrimSuffix(wildcardPath, "/tags/list"))

	case manifestsIdx > 0:
		name := wildcardPath[:manifestsIdx]
		ref := wildcardPath[manifestsIdx+len("/manifests/"):]
		if err := validateDockerName(name); err != nil {
			adapter.WriteJSONError(w, http.StatusBadRequest, adapter.ErrorResponse{
				Error:  "invalid image name",
				Reason: err.Error(),
			})
			return
		}
		// For internal namespaces, try serving from BlobStore first.
		if a.pushHandler != nil && a.cfg.Push.Enabled && a.resolver.IsPushAllowed(name) {
			if a.serveInternalManifest(w, r, name, ref) {
				return
			}
		}

		registry, imagePath, upstreamURL, err := a.resolver.Resolve(name)
		if err != nil {
			adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
				Error:  "registry not allowed",
				Reason: err.Error(),
			})
			_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
				EventType:  model.EventBlocked,
				ArtifactID: fmt.Sprintf("docker:%s:%s", name, ref),
				ClientIP:   r.RemoteAddr,
				UserAgent:  r.UserAgent(),
				Reason:     err.Error(),
			})
			return
		}
		a.handleManifest(w, r, registry, imagePath, upstreamURL, ref)

	case blobsIdx > 0:
		name := wildcardPath[:blobsIdx]
		digest := wildcardPath[blobsIdx+len("/blobs/"):]
		if err := validateDockerName(name); err != nil {
			adapter.WriteJSONError(w, http.StatusBadRequest, adapter.ErrorResponse{
				Error:  "invalid image name",
				Reason: err.Error(),
			})
			return
		}
		// For internal namespaces, serve blobs from BlobStore.
		if a.pushHandler != nil && a.cfg.Push.Enabled && a.resolver.IsPushAllowed(name) {
			if a.serveInternalBlob(w, r, name, digest) {
				return
			}
		}
		registry, imagePath, upstreamURL, err := a.resolver.Resolve(name)
		if err != nil {
			adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
				Error:  "registry not allowed",
				Reason: err.Error(),
			})
			return
		}
		a.proxyUpstream(w, r, upstreamURL, registry, "/v2/"+imagePath+"/blobs/"+digest)

	default:
		http.NotFound(w, r)
	}
}

// handleV2WildcardWrite routes POST/PUT/PATCH /v2/* to push handlers.
// Parses paths for blob uploads and manifest puts.
func (a *DockerAdapter) handleV2WildcardWrite(w http.ResponseWriter, r *http.Request) {
	if a.pushHandler == nil || !a.cfg.Push.Enabled {
		writeRegistryError(w, http.StatusForbidden, "DENIED", "requested access to the resource is denied",
			"push is not enabled on this proxy")
		return
	}

	wildcardPath := chi.URLParam(r, "*")

	// Match /blobs/uploads/ (POST initiate) or /blobs/uploads/{uuid} (PUT complete)
	uploadsIdx := strings.LastIndex(wildcardPath, "/blobs/uploads/")
	if uploadsIdx > 0 {
		name := wildcardPath[:uploadsIdx]
		suffix := wildcardPath[uploadsIdx+len("/blobs/uploads/"):]

		if err := validateDockerName(name); err != nil {
			adapter.WriteJSONError(w, http.StatusBadRequest, adapter.ErrorResponse{
				Error:  "invalid image name",
				Reason: err.Error(),
			})
			return
		}
		if !a.resolver.IsPushAllowed(name) {
			writePushDenied(w, name)
			return
		}

		switch {
		case suffix == "" && r.Method == http.MethodPost:
			// POST /v2/{name}/blobs/uploads/ → initiate upload
			a.pushHandler.handleBlobUploadInit(w, r, name)
			return
		case suffix != "" && r.Method == http.MethodPatch:
			// PATCH /v2/{name}/blobs/uploads/{uuid} → chunked upload data
			a.pushHandler.handleBlobUploadChunk(w, r, name, suffix)
			return
		case suffix != "" && r.Method == http.MethodPut:
			// PUT /v2/{name}/blobs/uploads/{uuid}?digest=... → complete upload
			a.pushHandler.handleBlobUploadComplete(w, r, name, suffix)
			return
		}
	}

	// Match /manifests/{ref} (PUT manifest)
	manifestsIdx := strings.LastIndex(wildcardPath, "/manifests/")
	if manifestsIdx > 0 && r.Method == http.MethodPut {
		name := wildcardPath[:manifestsIdx]
		ref := wildcardPath[manifestsIdx+len("/manifests/"):]

		if err := validateDockerName(name); err != nil {
			adapter.WriteJSONError(w, http.StatusBadRequest, adapter.ErrorResponse{
				Error:  "invalid image name",
				Reason: err.Error(),
			})
			return
		}
		if !a.resolver.IsPushAllowed(name) {
			writePushDenied(w, name)
			return
		}
		a.handleManifestPut(w, r, name, ref)
		return
	}

	http.NotFound(w, r)
}

// handleV2WildcardHead routes HEAD /v2/* to manifest or blob handlers.
//
// Manifest HEAD must return the same status / headers as GET (per OCI
// Distribution Spec) — the docker daemon issues HEAD before GET to discover
// the manifest digest, and a 404 here aborts the pull entirely.
func (a *DockerAdapter) handleV2WildcardHead(w http.ResponseWriter, r *http.Request) {
	wildcardPath := chi.URLParam(r, "*")

	// Match /manifests/{ref} for HEAD.
	if manifestsIdx := strings.LastIndex(wildcardPath, "/manifests/"); manifestsIdx > 0 {
		name := wildcardPath[:manifestsIdx]
		ref := wildcardPath[manifestsIdx+len("/manifests/"):]
		if err := validateDockerName(name); err != nil {
			adapter.WriteJSONError(w, http.StatusBadRequest, adapter.ErrorResponse{
				Error:  "invalid image name",
				Reason: err.Error(),
			})
			return
		}
		// For internal (push-allowed) namespaces, mirror the GET path: serve the
		// manifest HEAD from the durable store first. The docker push client issues
		// a manifest HEAD as an existence probe, so an already-pushed image must be
		// answered locally and never proxied upstream.
		pushAllowed := a.pushHandler != nil && a.cfg.Push.Enabled && a.resolver.IsPushAllowed(name)
		if pushAllowed && a.serveInternalManifestHead(w, r, name, ref) {
			return
		}
		registry, imagePath, upstreamURL, err := a.resolver.Resolve(name)
		if err != nil {
			adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
				Error:  "registry not allowed",
				Reason: err.Error(),
			})
			return
		}
		// A push-allowed name that misses the internal store is either a brand-new
		// push target or a pull-through. The gate never forwards client creds
		// upstream, so an upstream 401/403 means "not available here" — map it to
		// 404 so the docker push client proceeds to PUT instead of aborting on the
		// leaked upstream auth error. Genuine 200/404 from upstream pass through.
		a.handleManifestHead(w, r, registry, imagePath, upstreamURL, ref, pushAllowed)
		return
	}

	// Match /blobs/{digest} for HEAD
	blobsIdx := strings.LastIndex(wildcardPath, "/blobs/")
	if blobsIdx > 0 {
		digest := wildcardPath[blobsIdx+len("/blobs/"):]
		name := wildcardPath[:blobsIdx]
		if err := validateDockerName(name); err != nil {
			adapter.WriteJSONError(w, http.StatusBadRequest, adapter.ErrorResponse{
				Error:  "invalid image name",
				Reason: err.Error(),
			})
			return
		}

		// A push-allowed name answers from the internal store, scoped to the
		// repository (handleBlobHead).
		if a.pushHandler != nil && a.cfg.Push.Enabled && a.resolver.IsPushAllowed(name) {
			a.pushHandler.handleBlobHead(w, r, name, digest)
			return
		}

		// Fall through to upstream proxy for pull-through HEAD.
		registry, imagePath, upstreamURL, err := a.resolver.Resolve(name)
		if err != nil {
			adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
				Error:  "registry not allowed",
				Reason: err.Error(),
			})
			return
		}
		a.proxyUpstream(w, r, upstreamURL, registry, "/v2/"+imagePath+"/blobs/"+digest)
		return
	}

	http.NotFound(w, r)
}

// handleManifestPut handles PUT /v2/{name}/manifests/{ref}.
// Scans the manifest BEFORE returning success (Security Invariant #2).
func (a *DockerAdapter) handleManifestPut(w http.ResponseWriter, r *http.Request, name, ref string) {
	// Read manifest body (capped at 10 MB).
	const maxManifestSize = 10 << 20
	body, err := io.ReadAll(io.LimitReader(r.Body, maxManifestSize))
	if err != nil {
		log.Error().Err(err).Msg("docker push: failed to read manifest body")
		http.Error(w, "failed to read manifest", http.StatusInternalServerError)
		return
	}

	// Compute digest.
	h := sha256.Sum256(body)
	manifestDigest := "sha256:" + hex.EncodeToString(h[:])
	// A PUT by digest must carry exactly that content.
	if looksLikeManifestDigest(ref) && ref != manifestDigest {
		writeRegistryError(w, http.StatusBadRequest, "DIGEST_INVALID", "provided digest did not match uploaded content", manifestDigest)
		return
	}

	// Every referenced blob (config, layers, child manifests) must have been
	// uploaded to this repository. The blob store is global, so without this a
	// manifest could mount another repository's layer by digest (#414). The
	// repository row is created only once the manifest passes this check, so a
	// rejected PUT leaves no content-less internal row behind.
	refDigests := parseManifestBlobDigests(body)
	if len(refDigests) > MaxManifestBlobRefs {
		writeRegistryError(w, http.StatusBadRequest, "MANIFEST_INVALID", "manifest invalid",
			fmt.Sprintf("%v: %d > %d", ErrTooManyBlobRefs, len(refDigests), MaxManifestBlobRefs))
		return
	}
	if len(refDigests) > 0 {
		var missing []string
		existing, err := GetRepository(a.db, "", name)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			missing = refDigests
		case err != nil:
			log.Error().Err(err).Str("name", name).Msg("docker push: repo lookup failed")
			http.Error(w, "internal error", http.StatusServiceUnavailable)
			return
		default:
			missing, err = MissingRepoBlobs(r.Context(), a.db, existing.ID, refDigests)
			if err != nil {
				log.Error().Err(err).Str("name", name).Msg("docker push: failed to check referenced blobs")
				http.Error(w, "internal error", http.StatusServiceUnavailable)
				return
			}
		}
		if len(missing) > 0 {
			writeRegistryError(w, http.StatusBadRequest, "MANIFEST_BLOB_UNKNOWN", "blob unknown to registry", missing[0])
			return
		}
	}
	repo, err := EnsureRepository(a.db, "", name, true)
	if err != nil {
		log.Error().Err(err).Str("name", name).Msg("docker push: failed to ensure repository")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Store manifest as blob (detached context: manifest persistence must survive
	// client disconnect, like the scan below).
	mctx, mcancel := adapter.PipelineContextFrom(r.Context())
	defer mcancel()
	if err := a.pushHandler.blobStore.Put(mctx, manifestDigest, body); err != nil {
		log.Error().Err(err).Str("digest", manifestDigest).Msg("docker push: failed to store manifest blob")
		http.Error(w, "failed to store manifest", http.StatusInternalServerError)
		return
	}
	// A manifest list may reference this manifest as a child.
	if err := RecordBlobUpload(mctx, a.db, repo.ID, manifestDigest); err != nil {
		log.Error().Err(err).Str("digest", manifestDigest).Msg("docker push: failed to record manifest upload")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Build artifact ID and scanner artifact.
	safeName := MakeSafeName("", name)
	artifactID := fmt.Sprintf("docker:%s:%s", safeName, ref)

	// Write manifest to temp file for scanning.
	manifestTmp, err := writeManifestToTemp(body)
	if err != nil {
		log.Error().Err(err).Msg("docker push: failed to write manifest to temp file")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer os.Remove(manifestTmp)

	scanArtifact := scanner.Artifact{
		ID:        artifactID,
		Ecosystem: scanner.EcosystemDocker,
		Name:      safeName,
		Version:   ref,
		LocalPath: manifestTmp,
		SHA256:    hex.EncodeToString(h[:]),
		SizeBytes: int64(len(body)),
	}

	// Scan BEFORE returning success (Security Invariant #2).
	// Detach from the HTTP request context so client disconnect doesn't cancel the pipeline.
	pctx, pcancel := adapter.PipelineContextFrom(r.Context())
	defer pcancel()
	scanReport, scanErr := a.scanEngine.ScanAll(pctx, scanArtifact)
	if scanErr != nil {
		log.Error().Err(scanErr).Str("artifact", artifactID).Msg("docker push: scan engine error")
	}
	scanResults := scanReport.Results

	// Policy evaluation.
	policyResult := a.policyEng.EvaluateReport(pctx, scanArtifact, scanReport)
	// The stored status comes from the shared verdict, never from an override (ADR-023).
	pushStatus, pushReason, pushAt := adapter.SharedStatus(policyResult, time.Now().UTC())
	adapter.AuditServedUnderOverride(r.Context(), a.db, artifactID, policyResult)
	if len(policyResult.ScanUnavailable) > 0 {
		adapter.AuditScanUnavailable(r.Context(), a.db, policyResult, artifactID, "push", r.RemoteAddr, r.UserAgent())
	}
	log.Info().
		Str("artifact", artifactID).
		Str("action", string(policyResult.Action)).
		Str("reason", policyResult.Reason).
		Msg("docker push: policy decision")

	switch policyResult.Action {
	case policy.ActionRetryLater:
		adapter.WriteJSONError(w, http.StatusServiceUnavailable, adapter.ErrorResponse{
			Error:    "scanner unavailable",
			Artifact: artifactID,
			Reason:   policyResult.Reason,
		})
		return

	case policy.ActionBlock:
		_ = a.persistArtifact(artifactID, scanArtifact, hex.EncodeToString(h[:]), body, pushStatus, pushReason, pushAt, scanResults)
		adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
			Error:    "blocked",
			Artifact: artifactID,
			Reason:   policyResult.Reason,
		})
		_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
			EventType:  model.EventBlocked,
			ArtifactID: artifactID,
			Reason:     policyResult.Reason,
			ClientIP:   r.RemoteAddr,
			UserAgent:  r.UserAgent(),
		})
		return
	case policy.ActionQuarantine:
		_ = a.persistArtifact(artifactID, scanArtifact, hex.EncodeToString(h[:]), body, pushStatus, pushReason, pushAt, scanResults)
		adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
			Error:    "quarantined",
			Artifact: artifactID,
			Reason:   policyResult.Reason,
		})
		_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
			EventType:  model.EventQuarantined,
			ArtifactID: artifactID,
			Reason:     policyResult.Reason,
			ClientIP:   r.RemoteAddr,
			UserAgent:  r.UserAgent(),
		})
		return

	case policy.ActionAllowWithWarning:
		if err := a.commitPushedManifest(repo.ID, ref, artifactID, manifestDigest, body, scanArtifact, pushStatus, pushReason, pushAt, scanResults); err != nil {
			log.Error().Err(err).Str("artifact", artifactID).Msg("docker push: failed to commit manifest")
			http.Error(w, "failed to record manifest", http.StatusInternalServerError)
			return
		}
		_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
			EventType:  model.EventAllowedWithWarning,
			ArtifactID: artifactID,
			ClientIP:   r.RemoteAddr,
			UserAgent:  r.UserAgent(),
			Reason:     policyResult.Reason,
		})

		w.Header().Set("X-Shieldoo-Warning", "MEDIUM vulnerability detected; see admin dashboard for details")
		w.Header().Set("Docker-Content-Digest", manifestDigest)
		w.Header().Set("Location", fmt.Sprintf("/v2/%s/manifests/%s", name, ref))
		w.WriteHeader(http.StatusCreated)
		return
	}

	// Allow — record refs, status and tag (commitPushedManifest).
	if err := a.commitPushedManifest(repo.ID, ref, artifactID, manifestDigest, body, scanArtifact, pushStatus, pushReason, pushAt, scanResults); err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Msg("docker push: failed to commit manifest")
		http.Error(w, "failed to record manifest", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Docker-Content-Digest", manifestDigest)
	w.Header().Set("Location", fmt.Sprintf("/v2/%s/manifests/%s", name, ref))
	w.WriteHeader(http.StatusCreated)
}

// commitPushedManifest records an allowed pushed manifest: its layer refs, its
// tag, and its artifact + shared status. Any failure aborts the push (the
// caller answers 500) and every intermediate state fails closed:
//   - A clean shared status on an existing artifact id (tag move, re-push):
//     refs, then tag, then status. Until the status is
//     written, the new manifest and its layers sit under the previous status
//     of the tag's artifact id; when that was blocking, they stay blocked. The
//     old manifest's layers leave the ref set, and the tag leaves the old
//     manifest, before the status can turn clean (#414). A new artifact id
//     (new tag) has no previous status: refs, status, tag.
//   - A non-clean shared status (served to the pushing project through an
//     ALLOW override): status, then refs, then tag, so neither the new refs
//     nor the tag ever sit under a previous clean status.
//
// A failed tag move leaves the tag on the old manifest.
func (a *DockerAdapter) commitPushedManifest(repoID int64, ref, artifactID, manifestDigest string, body []byte, sa scanner.Artifact, status model.Status, reason string, at *time.Time, scanResults []scanner.ScanResult) error {
	refs := append(parseManifestBlobDigests(body), manifestDigest)
	persist := func() error {
		return a.persistArtifact(artifactID, sa, sa.SHA256, body, status, reason, at, scanResults)
	}
	recordRefs := func() error { return RecordBlobRefs(a.db, repoID, artifactID, refs) }
	tag := func() error { return UpsertTag(a.db, repoID, ref, manifestDigest, artifactID) }
	var steps []func() error
	switch {
	case status != model.StatusClean:
		steps = []func() error{persist, recordRefs, tag}
	default:
		// docker_tags.artifact_id references artifacts(id): a brand-new tag
		// needs the artifact row first. It has no previous status to fail
		// open under, so refs → status → tag is safe there.
		var existing int
		if err := a.db.Get(&existing, a.db.Rebind(`SELECT COUNT(*) FROM artifacts WHERE id = ?`), artifactID); err != nil {
			return fmt.Errorf("docker push: checking %s: %w", artifactID, err)
		}
		steps = []func() error{recordRefs, tag, persist}
		if existing == 0 {
			steps = []func() error{recordRefs, persist, tag}
		}
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return fmt.Errorf("docker push: committing %s: %w", artifactID, err)
		}
	}
	return nil
}

// writePushDenied refuses a push to a name that is not an internal push target
// (an upstream registry namespace, or a name that resolves to a Docker Hub
// official image) with the distribution-spec DENIED error.
func writePushDenied(w http.ResponseWriter, name string) {
	writeRegistryError(w, http.StatusForbidden, "DENIED", "requested access to the resource is denied",
		fmt.Sprintf("push to %q is forbidden: the name resolves to an upstream registry image (bare names and library/ resolve to Docker Hub official images); push to an internal namespace such as myteam/app", name))
}

// writeRegistryError writes a distribution-spec error body
// {"errors":[{"code","message","detail"}]} with the given status. Used for
// push errors such as MANIFEST_BLOB_UNKNOWN (a manifest references a blob not
// uploaded to the repository), DIGEST_INVALID, MANIFEST_INVALID and
// MANIFEST_UNKNOWN.
func writeRegistryError(w http.ResponseWriter, status int, code, message, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"errors": []map[string]string{{
			"code":    code,
			"message": message,
			"detail":  detail,
		}},
	})
}

// serveBackendTimeout bounds blobstore reads on the serve path so a slow or hung
// backend cannot pin a pull request open indefinitely.
const serveBackendTimeout = 60 * time.Second

// classifyServeError decides how a blobstore read error on a KNOWN internal tag
// is surfaced. Genuine absence may legitimately fall through to upstream; any
// other (transport/backend) error must fail closed — never serve unscanned
// upstream content for a name:ref that has an internal image.
func classifyServeError(err error) (fallThrough bool) {
	return errors.Is(err, cache.ErrBlobNotFound)
}

// looksLikeManifestDigest reports whether a manifest reference is a digest
// (algo:hex) rather than a named tag. Docker tags are [A-Za-z0-9_.-] and never
// contain a colon, so a colon unambiguously marks a digest reference.
func looksLikeManifestDigest(ref string) bool { return strings.Contains(ref, ":") }

// resolveInternalManifest maps a manifest reference (named tag OR digest) for an
// internal repo to its manifest digest and the artifact ids that reference it.
// The docker pull client resolves a tag and then re-fetches the manifest BY
// DIGEST, so both forms must resolve internally — a digest miss here previously
// fell through to upstream and broke pulls of pushed images.
//
// found=false → not a known internal manifest (caller falls through). A digest
// reference yields one artifact id per tag pointing at it; the caller gates on
// all of them (refuseInternalManifest), so a digest is refused if ANY tag
// pointing at it is refused.
func (a *DockerAdapter) resolveInternalManifest(repo *DockerRepository, name, ref string) (manifestDigest string, artifactIDs []string, found bool, err error) {
	safeName := MakeSafeName("", name)
	if looksLikeManifestDigest(ref) {
		tags, terr := GetTagByDigest(a.db, repo.ID, ref)
		if terr != nil {
			return "", nil, false, terr
		}
		if len(tags) == 0 {
			return "", nil, false, nil // digest not pushed here → fall through
		}
		for _, t := range tags {
			artifactIDs = append(artifactIDs, fmt.Sprintf("docker:%s:%s", safeName, t.Tag))
		}
		return ref, artifactIDs, true, nil
	}
	tag, terr := GetTag(a.db, repo.ID, ref)
	if terr != nil {
		return "", nil, false, nil // tag not found → fall through
	}
	return tag.ManifestDigest, []string{fmt.Sprintf("docker:%s:%s", safeName, ref)}, true, nil
}

// refuseInternalManifest runs the pull-through cache-hit serve gates on every
// artifact id that references a pushed manifest and writes the refusal; it
// returns true when the request was refused (#397):
//   - adapter.QuarantineBlocks: hard quarantine, soft quarantine without a
//     project ALLOW override, PENDING_SCAN, project DENY on a quarantined row;
//     answered by adapter.WriteQuarantineRefusal (403, or 503 + Retry-After
//     for a scanner outage);
//   - adapter.CheckCacheHitLicensePolicy: project DENY override on a clean row
//     and the requesting project's license policy (403).
//
// A status read error fails closed with 503. auditRefusal writes a BLOCKED
// row for a quarantine refusal (GET only; HEAD probes are not audited, as on
// the pull-through path).
func (a *DockerAdapter) refuseInternalManifest(w http.ResponseWriter, r *http.Request, artifactIDs []string, auditRefusal bool) bool {
	ctx := r.Context()
	for _, aid := range artifactIDs {
		status, err := adapter.GetArtifactStatus(a.db, aid)
		if err != nil {
			log.Error().Err(err).Str("artifact", aid).Msg("docker: failed to check internal artifact status, refusing to serve")
			http.Error(w, "internal error checking artifact status", http.StatusServiceUnavailable)
			return true
		}
		if adapter.QuarantineBlocks(ctx, a.db, a.policyEng, aid, status) {
			pending := adapter.WriteQuarantineRefusal(ctx, w, a.policyEng, aid, status)
			if auditRefusal {
				_ = adapter.WriteAuditLogCtx(ctx, a.db, model.AuditEntry{
					EventType:  model.EventBlocked,
					ArtifactID: aid,
					ClientIP:   r.RemoteAddr,
					UserAgent:  r.UserAgent(),
					Reason:     adapter.CachedRefusalReason(pending),
				})
			}
			return true
		}
	}
	for _, aid := range artifactIDs {
		if adapter.CheckCacheHitLicensePolicy(w, ctx, a.policyEng, a.db, aid) {
			return true
		}
	}
	return false
}

// serveInternalManifest tries to serve a manifest for an internally-pushed image.
// Returns true if it wrote a response, false only for a repository that is not
// a known internal one (the caller falls through to upstream). A known
// internal repository answers 404 MANIFEST_UNKNOWN for an unknown tag/digest
// and never falls through, like serveInternalBlob.
func (a *DockerAdapter) serveInternalManifest(w http.ResponseWriter, r *http.Request, name, ref string) bool {
	// Read-only lookup: a repository that is not a known internal one
	// (GetKnownInternalRepository) falls through to upstream; a known one
	// never does (like serveInternalBlob).
	repo, err := GetKnownInternalRepository(r.Context(), a.db, name)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false
		}
		log.Error().Err(err).Str("name", name).Msg("docker: repo lookup failed, failing closed")
		http.Error(w, "internal storage error", http.StatusServiceUnavailable)
		return true
	}

	manifestDigest, artifactIDs, found, err := a.resolveInternalManifest(repo, name, ref)
	if err != nil {
		log.Error().Err(err).Str("name", name).Str("ref", ref).Msg("docker: failed to resolve internal manifest")
		http.Error(w, "internal error checking artifact status", http.StatusServiceUnavailable)
		return true
	}
	if !found {
		writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown", ref)
		return true
	}
	if a.refuseInternalManifest(w, r, artifactIDs, true) {
		return true
	}
	artifactID := artifactIDs[0]

	// Fetch manifest from BlobStore.
	// Note: BlobStore is content-addressable (digest-keyed), so integrity
	// is inherent — the digest IS the content hash. No separate SHA256 check needed.
	// The manifest is known internal, so only genuine absence may fall through;
	// any backend/transport error must fail closed.
	mctx, mcancel := context.WithTimeout(r.Context(), serveBackendTimeout)
	defer mcancel()
	manifestBytes, err := a.pushHandler.blobStore.Get(mctx, manifestDigest)
	if err != nil {
		if classifyServeError(err) {
			log.Warn().Err(err).Str("digest", manifestDigest).Msg("docker: internal manifest bytes absent")
			writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown", ref)
			return true
		}
		log.Error().Err(err).Str("digest", manifestDigest).Msg("docker: backend error serving internal manifest, failing closed")
		http.Error(w, "internal storage error", http.StatusServiceUnavailable)
		return true
	}

	log.Info().Str("artifact", artifactID).Str("digest", manifestDigest).Msg("docker: serving internal manifest from blobstore")
	adapter.UpdateLastAccessedAt(a.db, artifactID)
	w.Header().Set("Content-Type", detectManifestContentType(manifestBytes))
	w.Header().Set("Docker-Content-Digest", manifestDigest)
	w.Header().Set("X-Shieldoo-Scanned", "true")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(manifestBytes)
	_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
		EventType:  model.EventServed,
		ArtifactID: artifactID,
		ClientIP:   r.RemoteAddr,
		UserAgent:  r.UserAgent(),
	})
	return true
}

// serveInternalManifestHead answers HEAD /manifests/{ref} for an internally-pushed
// image from the durable store, mirroring serveInternalManifest (quarantine-gated)
// but emitting headers only. Returns true if it handled the response (200/403/503),
// false to fall through to upstream resolution.
//
// Unlike the GET path it uses a read-only repository lookup (GetRepository) and
// never creates a repo row, so a HEAD existence probe for a pull-through name has
// no side effects.
func (a *DockerAdapter) serveInternalManifestHead(w http.ResponseWriter, r *http.Request, name, ref string) bool {
	repo, err := GetKnownInternalRepository(r.Context(), a.db, name)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false // not a known internal repo → fall through
		}
		log.Error().Err(err).Str("name", name).Msg("docker HEAD: repo lookup failed, failing closed")
		http.Error(w, "internal storage error", http.StatusServiceUnavailable)
		return true
	}

	manifestDigest, artifactIDs, found, err := a.resolveInternalManifest(repo, name, ref)
	if err != nil {
		log.Error().Err(err).Str("name", name).Str("ref", ref).Msg("docker HEAD: failed to resolve internal manifest")
		http.Error(w, "internal error checking artifact status", http.StatusServiceUnavailable)
		return true
	}
	if !found {
		// A known internal repository never falls through to upstream; the
		// push client then PUTs the new tag.
		w.WriteHeader(http.StatusNotFound)
		return true
	}
	// Same gates as GET: HEAD and GET must agree (security invariant 1).
	if a.refuseInternalManifest(w, r, artifactIDs, false) {
		return true
	}
	artifactID := artifactIDs[0]

	// Content-addressed digest key — integrity is inherent. Only genuine absence
	// may fall through; any backend/transport error fails closed.
	mctx, mcancel := context.WithTimeout(r.Context(), serveBackendTimeout)
	defer mcancel()
	manifestBytes, err := a.pushHandler.blobStore.Get(mctx, manifestDigest)
	if err != nil {
		if classifyServeError(err) {
			log.Warn().Err(err).Str("digest", manifestDigest).Msg("docker HEAD: internal manifest bytes absent")
			w.WriteHeader(http.StatusNotFound)
			return true
		}
		log.Error().Err(err).Str("digest", manifestDigest).Msg("docker HEAD: backend error, failing closed")
		http.Error(w, "internal storage error", http.StatusServiceUnavailable)
		return true
	}

	adapter.UpdateLastAccessedAt(a.db, artifactID)
	w.Header().Set("Content-Type", detectManifestContentType(manifestBytes))
	w.Header().Set("Docker-Content-Digest", manifestDigest)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(manifestBytes)))
	w.Header().Set("X-Shieldoo-Scanned", "true")
	w.WriteHeader(http.StatusOK)
	return true
}

// serveInternalBlob serves a pushed layer/config blob by digest, gated by the
// docker_blob_refs table: a blob is servable only if referenced by a manifest
// in this internal repo that the requesting project may pull (BlobServable).
// Returns true if it handled the response (served, 404, or 503).
func (a *DockerAdapter) serveInternalBlob(w http.ResponseWriter, r *http.Request, name, digest string) bool {
	repo, err := GetKnownInternalRepository(r.Context(), a.db, name) // read-only, content required
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false // not an internal repo — let normal resolution proceed
		}
		log.Error().Err(err).Str("name", name).Msg("docker: repo lookup failed, failing closed")
		http.Error(w, "internal storage error", http.StatusServiceUnavailable)
		return true
	}
	servable, err := BlobServable(r.Context(), a.db, a.policyEng, repo.ID, digest)
	if err != nil {
		log.Error().Err(err).Str("digest", digest).Msg("docker: blob authz check failed, failing closed")
		http.Error(w, "internal storage error", http.StatusServiceUnavailable)
		return true
	}
	if !servable {
		// Known internal repo but blob not referenced by a clean manifest
		// (foreign, or belongs to a quarantined image): deny explicitly. Never
		// fall through to upstream for an internal name.
		http.NotFound(w, r)
		return true
	}
	bctx, bcancel := context.WithTimeout(r.Context(), serveBackendTimeout)
	defer bcancel()
	rc, size, err := a.pushHandler.blobStore.GetStream(bctx, digest)
	if err != nil {
		if classifyServeError(err) {
			http.NotFound(w, r) // referenced but bytes missing → 404, not upstream
			return true
		}
		log.Error().Err(err).Str("digest", digest).Msg("docker: backend error serving internal blob, failing closed")
		http.Error(w, "internal storage error", http.StatusServiceUnavailable)
		return true
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", size))
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
	return true
}

// handleManifest runs the full scan-on-pull pipeline for manifest requests.
func (a *DockerAdapter) handleManifest(w http.ResponseWriter, r *http.Request, registry, imagePath, upstreamURL, ref string) {
	ctx := r.Context()

	// Auto-create repository record (fire-and-forget).
	_, _ = EnsureRepository(a.db, registry, imagePath, false)

	// Artifact ID format: docker:{safeName}:{ref}
	safeName := MakeSafeName(registry, imagePath)
	artifactID := fmt.Sprintf("docker:%s:%s", safeName, ref)

	// Pre-scan for typosquatting BEFORE pulling the image. Pull-only
	// (decision A): push to internal namespaces uses a separate handler
	// and is NOT gated by typosquat.
	if a.blockIfTyposquat(w, r, registry, imagePath, safeName) {
		return
	}

	// 1. Check if already in cache with a known status. Fail closed on DB errors.
	cachedPath, cacheErr := a.cache.Get(ctx, artifactID)
	if cacheErr == nil {
		// Cached — check status before serving. Fail closed on DB errors.
		status, err := adapter.GetArtifactStatus(a.db, artifactID)
		if err != nil {
			log.Error().Err(err).Str("artifact", artifactID).Msg("docker: failed to check artifact status, refusing to serve")
			http.Error(w, "internal error checking artifact status", http.StatusServiceUnavailable)
			return
		}
		if adapter.QuarantineBlocks(r.Context(), a.db, a.policyEng, artifactID, status) {
			pending := adapter.WriteQuarantineRefusal(r.Context(), w, a.policyEng, artifactID, status)
			_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
				EventType:  model.EventBlocked,
				ArtifactID: artifactID,
				ClientIP:   r.RemoteAddr,
				UserAgent:  r.UserAgent(),
				Reason:     adapter.CachedRefusalReason(pending),
			})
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
		// Serve cached manifest.
		if adapter.CheckCacheHitLicensePolicy(w, r.Context(), a.policyEng, a.db, artifactID) {
			return
		}
		adapter.UpdateLastAccessedAt(a.db, artifactID)
		manifestBytes, err := os.ReadFile(cachedPath)
		if err != nil {
			log.Error().Err(err).Str("artifact", artifactID).Msg("docker: failed to read cached manifest")
			http.Error(w, "internal error reading cached manifest", http.StatusInternalServerError)
			return
		}
		log.Info().Str("artifact", artifactID).Str("client", r.RemoteAddr).Msg("docker: serving from cache")
		w.Header().Set("Content-Type", detectManifestContentType(manifestBytes))
		w.Header().Set("X-Shieldoo-Scanned", "true")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(manifestBytes)
		_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
			EventType:  model.EventServed,
			ArtifactID: artifactID,
			ClientIP:   r.RemoteAddr,
			UserAgent:  r.UserAgent(),
		})
		// Trigger async sandbox scan (non-blocking).
		adapter.TriggerAsyncScan(r.Context(), scanner.Artifact{
			ID: artifactID, Ecosystem: scanner.EcosystemDocker, Name: safeName, Version: ref, LocalPath: cachedPath,
		}, cachedPath, a.db, a.policyEng)
		return
	}

	// 2. Acquire per-artifact lock to prevent concurrent download/scan races.
	unlock := adapter.ArtifactLocker.Lock(artifactID)
	defer unlock()

	// Detach from the HTTP request context — see PyPI adapter for rationale.
	pctx, pcancel := adapter.PipelineContextFrom(r.Context())
	defer pcancel()

	// 3. Re-check cache after acquiring lock — another request may have completed the pipeline.
	if cachedPath, err := a.cache.Get(pctx, artifactID); err == nil {
		status, err := adapter.GetArtifactStatus(a.db, artifactID)
		if err != nil {
			log.Error().Err(err).Str("artifact", artifactID).Msg("docker: failed to check artifact status after lock, refusing to serve")
			http.Error(w, "internal error checking artifact status", http.StatusServiceUnavailable)
			return
		}
		if adapter.QuarantineBlocks(r.Context(), a.db, a.policyEng, artifactID, status) {
			adapter.RefuseCachedHit(w, r, a.db, a.policyEng, artifactID, status)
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
		if adapter.CheckCacheHitLicensePolicy(w, r.Context(), a.policyEng, a.db, artifactID) {
			return
		}
		manifestBytes, err := os.ReadFile(cachedPath)
		if err != nil {
			log.Error().Err(err).Str("artifact", artifactID).Msg("docker: failed to read cached manifest after lock")
			http.Error(w, "internal error reading cached manifest", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", detectManifestContentType(manifestBytes))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(manifestBytes)
		return
	}

	// A hard quarantine blocks every project, also on a cache miss (ADR-023).
	if adapter.RefuseHardQuarantine(w, r, a.db, artifactID) {
		return
	}

	// 4. Download manifest from upstream (capped at 10 MB).
	manifestBytes, manifestContentType, err := a.fetchManifest(pctx, r, upstreamURL, registry, imagePath, ref)
	if err != nil {
		// Forward upstream's status verbatim — per OCI Distribution Spec,
		// manifest GET and HEAD must agree on status for the same path
		// (e.g. 404 must remain 404). Converting upstream client errors to
		// 502 breaks docker daemon's attestation discovery (Docker 29+
		// probes sha256-... tag forms expecting 404; treats 502 as fatal).
		var upstreamErr *upstreamHTTPError
		if errors.As(err, &upstreamErr) {
			log.Info().Int("upstream_status", upstreamErr.StatusCode).Str("artifact", artifactID).Msg("docker: forwarding upstream non-200 status")
			ct := upstreamErr.ContentType
			if ct == "" {
				ct = "application/json"
			}
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(upstreamErr.StatusCode)
			if len(upstreamErr.Body) > 0 {
				_, _ = w.Write(upstreamErr.Body)
			}
			return
		}
		log.Error().Err(err).Str("artifact", artifactID).Msg("docker: failed to fetch manifest from upstream")
		http.Error(w, "failed to fetch manifest from upstream", http.StatusBadGateway)
		return
	}

	// 5. Download full image to temp OCI tarball for scanning.
	// Build the image ref: strip any http:// or https:// scheme from upstreamURL for crane.
	upstreamHost := strings.TrimPrefix(strings.TrimPrefix(upstreamURL, "https://"), "http://")
	// Docker Hub images must use index.docker.io for crane to handle OAuth2 token exchange.
	if upstreamHost == "registry-1.docker.io" {
		upstreamHost = "index.docker.io"
	}
	imageRef := upstreamHost + "/" + imagePath + ":" + ref
	// For plain tag refs (not digests), crane uses the ref as-is.
	// If ref looks like a digest (sha256:...), use @ notation.
	if strings.HasPrefix(ref, "sha256:") {
		imageRef = upstreamHost + "/" + imagePath + "@" + ref
	}

	craneOpts := []crane.Option{
		crane.WithContext(pctx),
		crane.WithAuthFromKeychain(authn.DefaultKeychain),
	}
	tarPath, tarSize, tarSHA, err := pullImageToTar(pctx, imageRef, craneOpts...)
	if err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Str("image_ref", imageRef).Msg("docker: failed to pull image for scanning")
		http.Error(w, "failed to pull image for scanning", http.StatusBadGateway)
		return
	}
	defer os.Remove(tarPath)

	// Compute SHA256 of manifest for the artifact record.
	manifestHash := sha256.Sum256(manifestBytes)
	manifestSHA := hex.EncodeToString(manifestHash[:])

	// Upstream integrity check — detect content mutation for known artifacts.
	if err := adapter.VerifyUpstreamIntegrity(a.db, artifactID, manifestSHA); err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Msg("SECURITY: upstream content mutation detected")
		adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
			Error:    "integrity_violation",
			Artifact: artifactID,
			Reason:   "upstream content changed since last scan — artifact quarantined, admin must delete and re-approve",
		})
		return
	}

	// 6. Build scanner.Artifact (point at tarball for scanning).
	// IMPORTANT: Name is set to safeName (not imagePath) so model.Artifact.ID() matches artifactID.
	scanArtifact := scanner.Artifact{
		ID:          artifactID,
		Ecosystem:   scanner.EcosystemDocker,
		Name:        safeName,
		Version:     ref,
		LocalPath:   tarPath,
		SHA256:      tarSHA,
		SizeBytes:   tarSize,
		UpstreamURL: upstreamURL + "/v2/" + imagePath + "/manifests/" + ref,
	}

	// 7. Scan via scan engine.
	log.Info().Str("artifact", artifactID).Str("client", r.RemoteAddr).Msg("docker: starting scan pipeline")
	scanReport, err := a.scanEngine.ScanAll(pctx, scanArtifact)
	if err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Msg("docker: scan engine error")
	}
	scanResults := scanReport.Results
	for _, sr := range scanResults {
		l := log.Info().
			Str("artifact", artifactID).
			Str("scanner", sr.ScannerID).
			Str("verdict", string(sr.Verdict)).
			Float32("confidence", sr.Confidence).
			Dur("duration", sr.Duration)
		if sr.Error != nil {
			l = l.Err(sr.Error)
		}
		if len(sr.Findings) > 0 {
			l = l.Int("findings", len(sr.Findings))
		}
		l.Msg("docker: scan result")
	}

	// 8. Policy evaluation.
	policyResult := a.policyEng.EvaluateReport(pctx, scanArtifact, scanReport)
	// Shared status comes from the base verdict, never from an override (ADR-023).
	sharedStatus, sharedReason, sharedAt := adapter.SharedStatus(policyResult, time.Now().UTC())
	adapter.AuditServedUnderOverride(r.Context(), a.db, artifactID, policyResult)
	if len(policyResult.ScanUnavailable) > 0 {
		adapter.AuditScanUnavailable(r.Context(), a.db, policyResult, artifactID, "pull", r.RemoteAddr, r.UserAgent())
	}
	log.Info().
		Str("artifact", artifactID).
		Str("action", string(policyResult.Action)).
		Str("reason", policyResult.Reason).
		Msg("docker: policy decision")

	// 9. Act on policy result.
	switch policyResult.Action {
	case policy.ActionRetryLater:
		adapter.WriteRetryLater(w, artifactID, policyResult.Reason, a.policyEng.RetryAfter())
		return

	case policy.ActionBlock:
		_ = a.persistArtifact(artifactID, scanArtifact, manifestSHA, manifestBytes, sharedStatus, sharedReason, sharedAt, scanResults)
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
		_ = a.persistArtifact(artifactID, scanArtifact, manifestSHA, manifestBytes, sharedStatus, sharedReason, sharedAt, scanResults)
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
		_ = a.persistArtifact(artifactID, scanArtifact, manifestSHA, manifestBytes, sharedStatus, sharedReason, sharedAt, scanResults)
		_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
			EventType:  model.EventAllowedWithWarning,
			ArtifactID: artifactID,
			ClientIP:   r.RemoteAddr,
			UserAgent:  r.UserAgent(),
			Reason:     policyResult.Reason,
		})

		// Cache manifest before serving.
		manifestTmp, tmpErr := writeManifestToTemp(manifestBytes)
		if tmpErr != nil {
			log.Error().Err(tmpErr).Str("artifact", artifactID).Msg("docker: failed to write manifest to temp file for caching (allow-with-warning)")
		} else {
			defer os.Remove(manifestTmp)
			cacheArtifact := scanner.Artifact{
				ID:          artifactID,
				Ecosystem:   scanner.EcosystemDocker,
				Name:        safeName,
				Version:     ref,
				LocalPath:   manifestTmp,
				SHA256:      manifestSHA,
				SizeBytes:   int64(len(manifestBytes)),
				UpstreamURL: scanArtifact.UpstreamURL,
			}
			if err := a.cache.Put(pctx, cacheArtifact, manifestTmp); err != nil {
				log.Warn().Err(err).Str("artifact", cacheArtifact.ID).Msg("docker: cache put failed; artifact will be re-fetched and re-scanned on next request")
			}
		}

		w.Header().Set("X-Shieldoo-Warning", "MEDIUM vulnerability detected; see admin dashboard for details")
		if manifestContentType != "" {
			w.Header().Set("Content-Type", manifestContentType)
		} else {
			w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
		}
		w.Header().Set("X-Shieldoo-Scanned", "true")
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, bytes.NewReader(manifestBytes))
		adapter.TriggerAsyncScan(r.Context(), scanArtifact, scanArtifact.LocalPath, a.db, a.policyEng)
		adapter.TriggerAsyncSBOMWrite(r.Context(), artifactID, scanResults)
		return
	}

	// 10. Allow — cache manifest and serve.
	// Write manifest to a temp file for caching (cache.Put expects a file path).
	manifestTmp, err := writeManifestToTemp(manifestBytes)
	if err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Msg("docker: failed to write manifest to temp file for caching")
		// Still serve the manifest even if caching fails.
	} else {
		defer os.Remove(manifestTmp)
		// Store the manifest (not the tarball) in cache so subsequent requests are fast.
		cacheArtifact := scanner.Artifact{
			ID:          artifactID,
			Ecosystem:   scanner.EcosystemDocker,
			Name:        safeName,
			Version:     ref,
			LocalPath:   manifestTmp,
			SHA256:      manifestSHA,
			SizeBytes:   int64(len(manifestBytes)),
			UpstreamURL: scanArtifact.UpstreamURL,
		}
		if err := a.cache.Put(pctx, cacheArtifact, manifestTmp); err != nil {
			log.Warn().Err(err).Str("artifact", cacheArtifact.ID).Msg("docker: cache put failed; artifact will be re-fetched and re-scanned on next request")
		}
		_ = a.persistArtifact(artifactID, scanArtifact, manifestSHA, manifestBytes, sharedStatus, sharedReason, sharedAt, scanResults)
	}

	_ = adapter.WriteAuditLogCtx(r.Context(), a.db, model.AuditEntry{
		EventType:  model.EventServed,
		ArtifactID: artifactID,
		ClientIP:   r.RemoteAddr,
		UserAgent:  r.UserAgent(),
	})

	if manifestContentType != "" {
		w.Header().Set("Content-Type", manifestContentType)
	} else {
		w.Header().Set("Content-Type", "application/vnd.docker.distribution.manifest.v2+json")
	}
	w.Header().Set("X-Shieldoo-Scanned", "true")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, bytes.NewReader(manifestBytes))

	// Trigger async sandbox scan (non-blocking).
	adapter.TriggerAsyncScan(r.Context(), scanArtifact, scanArtifact.LocalPath, a.db, a.policyEng)
	adapter.TriggerAsyncSBOMWrite(r.Context(), artifactID, scanResults)
}

// fetchManifest downloads the manifest from the upstream registry.
// Returns the manifest body (capped at 10 MB), the content-type, and any error.
// SECURITY: Uses per-registry credentials from config, NOT client Authorization header.
func (a *DockerAdapter) fetchManifest(ctx context.Context, r *http.Request, upstreamURL, registryHost, name, ref string) ([]byte, string, error) {
	target := upstreamURL + "/v2/" + name + "/manifests/" + ref
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, "", fmt.Errorf("docker: fetch manifest: building request: %w", err)
	}

	// Forward Accept header (needed for manifest negotiation).
	if v := r.Header.Get("Accept"); v != "" {
		req.Header.Set("Accept", v)
	}

	// SECURITY: Use per-registry credentials from config, NOT client's Authorization header.
	if auth := a.resolver.AuthForRegistry(registryHost); auth != "" {
		req.Header.Set("Authorization", auth)
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("docker: fetch manifest: %w", err)
	}

	// Handle 401 — Bearer token exchange (Docker Registry v2 auth flow).
	if resp.StatusCode == http.StatusUnauthorized {
		wwwAuth := resp.Header.Get("Www-Authenticate")
		resp.Body.Close()
		realm, service, scope, ok := parseWwwAuthenticate(wwwAuth)
		if !ok {
			return nil, "", fmt.Errorf("docker: fetch manifest: 401 but no parseable Www-Authenticate header")
		}
		token, tokenErr := a.tokenExch.exchangeToken(ctx, realm, service, scope)
		if tokenErr != nil {
			return nil, "", fmt.Errorf("docker: fetch manifest: token exchange: %w", tokenErr)
		}
		// Retry with Bearer token.
		req2, err2 := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err2 != nil {
			return nil, "", fmt.Errorf("docker: fetch manifest: building retry request: %w", err2)
		}
		if v := r.Header.Get("Accept"); v != "" {
			req2.Header.Set("Accept", v)
		}
		req2.Header.Set("Authorization", "Bearer "+token)
		resp, err = a.httpClient.Do(req2)
		if err != nil {
			return nil, "", fmt.Errorf("docker: fetch manifest: retry after token exchange: %w", err)
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// Capture upstream's body (capped) so the caller can forward it
		// verbatim — preserves OCI error envelopes like
		// {"errors":[{"code":"MANIFEST_UNKNOWN",...}]} that the docker daemon
		// uses for control flow (e.g. attestation discovery treats 404 with
		// MANIFEST_UNKNOWN as "not present, skip").
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, "", &upstreamHTTPError{
			StatusCode:  resp.StatusCode,
			ContentType: resp.Header.Get("Content-Type"),
			Body:        body,
		}
	}

	// Cap manifest responses at 10 MB.
	const maxManifestSize = 10 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestSize))
	if err != nil {
		return nil, "", fmt.Errorf("docker: fetch manifest: reading body: %w", err)
	}

	// SECURITY: Verify manifest digest matches upstream's claim.
	if upstreamDigest := resp.Header.Get("Docker-Content-Digest"); upstreamDigest != "" {
		h := sha256.Sum256(body)
		computed := "sha256:" + hex.EncodeToString(h[:])
		if computed != upstreamDigest {
			return nil, "", fmt.Errorf("docker: manifest digest mismatch: computed %s, upstream claims %s", computed, upstreamDigest)
		}
	}

	return body, resp.Header.Get("Content-Type"), nil
}

// pullImageToTar pulls the image using crane and saves it as an OCI tarball.
// Returns (tarPath, sizeBytes, sha256hex, error).
func pullImageToTar(ctx context.Context, imageRef string, opts ...crane.Option) (string, int64, string, error) {
	img, err := crane.Pull(imageRef, opts...)
	if err != nil {
		return "", 0, "", fmt.Errorf("docker: crane pull %s: %w", imageRef, err)
	}

	tmp, err := os.CreateTemp("", "shieldoo-gate-docker-*.tar")
	if err != nil {
		return "", 0, "", fmt.Errorf("docker: creating temp tar file: %w", err)
	}
	tmp.Close()

	if err := crane.Save(img, imageRef, tmp.Name()); err != nil {
		os.Remove(tmp.Name())
		return "", 0, "", fmt.Errorf("docker: saving image tarball: %w", err)
	}

	// Compute size and SHA256 of the saved tarball.
	f, err := os.Open(tmp.Name())
	if err != nil {
		os.Remove(tmp.Name())
		return "", 0, "", fmt.Errorf("docker: opening image tarball: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		os.Remove(tmp.Name())
		return "", 0, "", fmt.Errorf("docker: hashing image tarball: %w", err)
	}

	return tmp.Name(), size, hex.EncodeToString(h.Sum(nil)), nil
}

// writeManifestToTemp writes manifest bytes to a temporary file and returns its path.
func writeManifestToTemp(manifestBytes []byte) (string, error) {
	tmp, err := os.CreateTemp("", "shieldoo-gate-docker-manifest-*.json")
	if err != nil {
		return "", fmt.Errorf("docker: creating manifest temp file: %w", err)
	}
	defer tmp.Close()

	if _, err := tmp.Write(manifestBytes); err != nil {
		os.Remove(tmp.Name())
		return "", fmt.Errorf("docker: writing manifest temp file: %w", err)
	}
	return tmp.Name(), nil
}

// persistArtifact writes the artifact, status, and scan results to the DB.
//
// manifestBody is the raw manifest JSON (the same bytes we already had in scope
// at every call site, regardless of push/pull). It is used for two things:
//   - artifacts.size_bytes = len(manifestBody) — preserves the existing semantics
//     (manifest JSON byte count, consistent with how every other ecosystem populates it)
//   - parse + upsert into docker_manifest_meta so the UI can show real image size
//
// Parse failures are logged and swallowed — they never fail the artifact write.
func (a *DockerAdapter) persistArtifact(
	artifactID string,
	sa scanner.Artifact,
	manifestSHA string,
	manifestBody []byte,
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
		SHA256:         manifestSHA,
		SizeBytes:      int64(len(manifestBody)),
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
	if err := adapter.InsertScanResults(a.db, artifactID, scanResults); err != nil {
		return err
	}

	// Best-effort: parse and upsert manifest metadata. Failures are logged but
	// never propagated — the artifact and status writes above are the load-bearing
	// path. The UI gracefully renders rows with no docker_manifest_meta sidecar.
	if meta, err := ParseManifestMeta(manifestBody); err != nil {
		log.Info().Err(err).Str("artifact", artifactID).Msg("docker: manifest metadata parse failed, sidecar row skipped")
	} else if upErr := UpsertManifestMeta(context.Background(), a.db, artifactID, meta); upErr != nil {
		log.Warn().Err(upErr).Str("artifact", artifactID).Msg("docker: manifest metadata upsert failed")
	}

	return nil
}

// doUpstreamGet issues an authenticated GET to the upstream registry, handling
// the Docker Registry v2 Bearer token exchange when the first attempt returns
// 401. On success it returns the response (the caller owns and must close
// resp.Body); on failure it returns (nil, httpStatus, message) for the caller
// to relay to the client.
//
// A 401 whose Www-Authenticate header is not parseable is returned as-is (with
// its body already closed) so the caller relays the upstream status verbatim.
//
// SECURITY: Uses per-registry credentials from config, NOT the client
// Authorization header.
func (a *DockerAdapter) doUpstreamGet(r *http.Request, upstreamURL, registryHost, path, rawQuery string) (*http.Response, int, string) {
	target := upstreamURL + path
	if rawQuery != "" {
		target += "?" + rawQuery
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		return nil, http.StatusInternalServerError, "upstream request error"
	}

	// Forward Accept header only. NEVER forward Authorization from client.
	if v := r.Header.Get("Accept"); v != "" {
		req.Header.Set("Accept", v)
	}
	// Use per-registry credentials from config.
	if auth := a.resolver.AuthForRegistry(registryHost); auth != "" {
		req.Header.Set("Authorization", auth)
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, http.StatusBadGateway, "upstream unreachable"
	}

	// Handle 401 — Bearer token exchange (Docker Registry v2 auth flow).
	if resp.StatusCode == http.StatusUnauthorized {
		wwwAuth := resp.Header.Get("Www-Authenticate")
		resp.Body.Close()
		realm, service, scope, ok := parseWwwAuthenticate(wwwAuth)
		if ok {
			token, tokenErr := a.tokenExch.exchangeToken(r.Context(), realm, service, scope)
			if tokenErr != nil {
				log.Error().Err(tokenErr).Str("target", target).Msg("docker: proxy upstream: token exchange failed")
				return nil, http.StatusBadGateway, "upstream auth failed"
			}
			// Retry with Bearer token.
			req2, err2 := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
			if err2 != nil {
				return nil, http.StatusInternalServerError, "upstream request error"
			}
			if v := r.Header.Get("Accept"); v != "" {
				req2.Header.Set("Accept", v)
			}
			req2.Header.Set("Authorization", "Bearer "+token)
			resp, err = a.httpClient.Do(req2)
			if err != nil {
				return nil, http.StatusBadGateway, "upstream unreachable"
			}
		}
		// If Www-Authenticate was not parseable, fall through and relay the 401 as-is.
	}
	return resp, 0, ""
}

// proxyUpstream forwards the request to the upstream registry and relays the response.
// Used for blob pass-through only.
// SECURITY: Uses per-registry credentials from config, NOT client Authorization header.
func (a *DockerAdapter) proxyUpstream(w http.ResponseWriter, r *http.Request, upstreamURL, registryHost, path string) {
	resp, errStatus, errMsg := a.doUpstreamGet(r, upstreamURL, registryHost, path, "")
	if resp == nil {
		http.Error(w, errMsg, errStatus)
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

// blockIfTyposquat runs the typosquat scanner on a Docker pull request before
// any upstream interaction. Returns true if the pull was blocked (response
// already written). Returns false if the image name is clean, no typosquat
// scanner is registered, or an active policy override permits the pull.
//
// imageNameForScan derivation: for Docker Hub paths (registry == "docker.io")
// that begin with "library/", the prefix is stripped before consulting the
// scanner so the bare-name seed entries match. For non-library/ paths and
// non-Docker-Hub registries, the imagePath is passed as-is.
//
// The synthetic typosquat row uses safeName so the artifact ID matches the
// existing post-scan path's MakeSafeName() shape. version="*" per decision C.
//
// Pull only (decision A) — handleManifestPut never calls this helper.
func (a *DockerAdapter) blockIfTyposquat(w http.ResponseWriter, r *http.Request, registry, imagePath, safeName string) bool {
	imageNameForScan := imagePath
	if registry == "docker.io" && strings.HasPrefix(imagePath, "library/") {
		imageNameForScan = strings.TrimPrefix(imagePath, "library/")
	}

	result, ok := a.scanEngine.PreScanTyposquat(r.Context(), imageNameForScan, scanner.EcosystemDocker)
	if !ok {
		return false
	}
	if result.Verdict != scanner.VerdictSuspicious && result.Verdict != scanner.VerdictMalicious {
		return false
	}

	// Synthetic 3-segment ID: docker:{safeName}:* — drops the ref slot from
	// the full runtime ID (typosquat is name-based; one row covers all tags).
	artifactID := fmt.Sprintf("docker:%s:%s", safeName, adapter.TyposquatPlaceholderVersion)

	auditCtx, auditCancel := adapter.DetachedAuditContext(r.Context(), 5*time.Second)
	defer auditCancel()

	if a.policyEng != nil {
		// Override scope is name-based: match by safeName, ignoring the ref.
		if overrideID, hasOverride := a.policyEng.HasOverride(r.Context(), scanner.EcosystemDocker, safeName, ""); hasOverride {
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
		Float32("confidence", result.Confidence).Msg("typosquat pre-scan: blocked before upstream pull")

	if err := adapter.PersistTyposquatBlock(a.db, artifactID, scanner.EcosystemDocker, safeName, result, time.Now().UTC()); err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Msg("typosquat pre-scan: failed to persist block record")
	}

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
// log entries — keeps the popular-image name in the audit trail while the
// public 403 response stays generic.
func typosquatBlockReason(result scanner.ScanResult) string {
	if len(result.Findings) > 0 {
		return "typosquat pre-scan: " + result.Findings[0].Description
	}
	return "typosquat pre-scan: " + string(result.Verdict)
}

// validateDockerName returns an error if the image name contains unsafe characters.
// Docker image names are of the form: [registry/][namespace/]repository
func validateDockerName(name string) error {
	if name == "" {
		return fmt.Errorf("docker: image name must not be empty")
	}
	// Allow alphanumeric, dash, underscore, dot, slash, colon (for port), and @ for digest refs.
	for _, c := range name {
		if !isDockerNameChar(c) {
			return fmt.Errorf("docker: image name %q contains invalid character %q", name, c)
		}
	}
	// Prevent path traversal.
	if strings.Contains(name, "..") {
		return fmt.Errorf("docker: image name %q contains path traversal sequence", name)
	}
	return nil
}

func isDockerNameChar(c rune) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '/' || c == ':' || c == '@'
}

// detectManifestContentType returns the Content-Type header value for a JSON
// manifest body by reading its `mediaType` field. Falls back to the docker
// distribution v2 manifest type when the field is absent or the body is not
// parseable as JSON. Cached manifests do not preserve upstream's Content-Type
// header, so the value is reconstructed from the body — getting it wrong
// causes the docker daemon to misinterpret the manifest (e.g. parse an OCI
// image index as a single-arch v2 manifest and fail).
func detectManifestContentType(body []byte) string {
	var probe struct {
		MediaType string `json:"mediaType"`
	}
	if err := json.Unmarshal(body, &probe); err == nil && probe.MediaType != "" {
		return probe.MediaType
	}
	return "application/vnd.docker.distribution.manifest.v2+json"
}

// handleManifestHead implements HEAD /v2/{name}/manifests/{reference} per the
// OCI Distribution Spec. The docker daemon issues HEAD before GET to discover
// the manifest digest and decide whether to fetch the full manifest; if HEAD
// 404s, the daemon surfaces "not found" and never issues GET.
//
// Behavior:
//   1. Quarantined artifacts return 403 (mirrors GET).
//   2. Cached manifests return derived headers (digest, content-type, length)
//      with no body.
//   3. Cache miss: HEAD is proxied to upstream so the daemon gets upstream's
//      digest. The follow-up GET runs the full scan pipeline — HEAD itself is
//      a metadata probe and does not deliver any artifact content.
func (a *DockerAdapter) handleManifestHead(w http.ResponseWriter, r *http.Request, registry, imagePath, upstreamURL, ref string, mapAuthToNotFound bool) {
	artifactID := fmt.Sprintf("docker:%s:%s", MakeSafeName(registry, imagePath), ref)

	// Quarantine gate — fail closed if status lookup itself errors.
	status, err := adapter.GetArtifactStatus(a.db, artifactID)
	if err != nil {
		log.Error().Err(err).Str("artifact", artifactID).Msg("docker HEAD: status lookup failed, refusing to serve")
		http.Error(w, "internal error checking artifact status", http.StatusServiceUnavailable)
		return
	}
	if adapter.QuarantineBlocks(r.Context(), a.db, a.policyEng, artifactID, status) {
		adapter.WriteQuarantineRefusal(r.Context(), w, a.policyEng, artifactID, status)
		return
	}
	// A project DENY override blocks HEAD the same way it blocks GET.
	if a.policyEng != nil {
		if hit, ok := a.policyEng.LookupOverrideForArtifact(r.Context(), artifactID); ok && hit.Kind == policy.OverrideKindDeny {
			adapter.WriteJSONError(w, http.StatusForbidden, adapter.ErrorResponse{
				Error:    "blocked",
				Artifact: artifactID,
				Reason:   fmt.Sprintf("project policy override (deny) [override_id=%d]", hit.ID),
			})
			return
		}
	}

	// Cache hit: synthesize headers from the stored manifest body.
	if cachedPath, cacheErr := a.cache.Get(r.Context(), artifactID); cacheErr == nil {
		// Same project license decision as the GET cache-hit path (security
		// invariant 1: HEAD and GET must agree). A cache miss is proxied
		// upstream; the following GET runs the scan pipeline, which applies
		// the license policy to the fresh SBOM.
		if adapter.CheckCacheHitLicensePolicy(w, r.Context(), a.policyEng, a.db, artifactID) {
			return
		}
		manifestBytes, readErr := os.ReadFile(cachedPath)
		if readErr == nil {
			sum := sha256.Sum256(manifestBytes)
			digest := "sha256:" + hex.EncodeToString(sum[:])
			w.Header().Set("Content-Type", detectManifestContentType(manifestBytes))
			w.Header().Set("Docker-Content-Digest", digest)
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(manifestBytes)))
			w.Header().Set("X-Shieldoo-Scanned", "true")
			w.WriteHeader(http.StatusOK)
			return
		}
		log.Warn().Err(readErr).Str("artifact", artifactID).Msg("docker HEAD: cache hit but read failed; falling through to upstream")
	}

	// Cache miss: proxy HEAD upstream.
	a.proxyManifestHead(w, r, upstreamURL, registry, imagePath, ref, mapAuthToNotFound)
}

// proxyManifestHead forwards HEAD /v2/{name}/manifests/{ref} to the upstream
// registry, including the Docker v2 Bearer-token exchange flow. No body is
// written (HEAD); the upstream's status, Docker-Content-Digest, Content-Type,
// and Content-Length are relayed to the client.
//
// SECURITY: Uses per-registry credentials from config, NOT client Authorization.
func (a *DockerAdapter) proxyManifestHead(w http.ResponseWriter, r *http.Request, upstreamURL, registryHost, name, ref string, mapAuthToNotFound bool) {
	target := upstreamURL + "/v2/" + name + "/manifests/" + ref

	// authError writes the upstream-auth-failure response. For a push-allowed
	// name (mapAuthToNotFound) the gate cannot serve the artifact anyway, so a
	// failure to authenticate upstream is reported as 404 ("not present here") —
	// this lets the docker push client proceed to PUT rather than aborting on a
	// leaked upstream 401. Otherwise the original gateway error is preserved.
	authError := func(origMsg string, origCode int) {
		if mapAuthToNotFound {
			http.NotFound(w, r)
			return
		}
		http.Error(w, origMsg, origCode)
	}

	build := func(authHeader string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodHead, target, nil)
		if err != nil {
			return nil, err
		}
		if v := r.Header.Get("Accept"); v != "" {
			req.Header.Set("Accept", v)
		}
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		return req, nil
	}

	req, err := build(a.resolver.AuthForRegistry(registryHost))
	if err != nil {
		http.Error(w, "upstream request error", http.StatusInternalServerError)
		return
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		log.Error().Err(err).Str("target", target).Msg("docker HEAD manifest: upstream unreachable")
		http.Error(w, "upstream unreachable", http.StatusBadGateway)
		return
	}

	if resp.StatusCode == http.StatusUnauthorized {
		wwwAuth := resp.Header.Get("Www-Authenticate")
		resp.Body.Close()
		realm, service, scope, ok := parseWwwAuthenticate(wwwAuth)
		if !ok {
			authError("upstream auth challenge unparseable", http.StatusBadGateway)
			return
		}
		token, tokenErr := a.tokenExch.exchangeToken(r.Context(), realm, service, scope)
		if tokenErr != nil {
			log.Error().Err(tokenErr).Str("target", target).Msg("docker HEAD manifest: token exchange failed")
			authError("upstream auth failed", http.StatusBadGateway)
			return
		}
		req2, _ := build("Bearer " + token)
		resp, err = a.httpClient.Do(req2)
		if err != nil {
			http.Error(w, "upstream unreachable", http.StatusBadGateway)
			return
		}
	}
	defer resp.Body.Close()

	// A push-allowed name whose upstream existence probe is denied (401/403) is
	// reported as absent so the docker push client proceeds to PUT.
	if mapAuthToNotFound && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
		http.NotFound(w, r)
		return
	}

	for key, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(key, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	// HEAD: no body.
}

// upstreamHTTPError represents a non-2xx response from the upstream registry,
// returned by fetchManifest so the GET handler can forward the status to the
// client. Without this, every non-200 collapses into a 502 — breaking docker
// daemon flows that depend on specific upstream statuses (e.g. attestation
// discovery treats 404 as "not present, skip" but 502 as fatal).
type upstreamHTTPError struct {
	StatusCode  int
	ContentType string
	Body        []byte
}

func (e *upstreamHTTPError) Error() string {
	return fmt.Sprintf("upstream returned %d", e.StatusCode)
}
