package docker

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"

	"github.com/google/uuid"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// uploadSession tracks an in-progress blob upload.
type uploadSession struct {
	uuid string
	name string // image name
	data []byte // accumulated data from PATCH chunks
}

// pushHandler manages OCI push operations.
type pushHandler struct {
	sessions  sync.Map // uuid → *uploadSession
	blobStore *BlobStore
	db        *config.GateDB
}

func newPushHandler(blobStore *BlobStore, db *config.GateDB) *pushHandler {
	return &pushHandler{blobStore: blobStore, db: db}
}

// loadSession returns the upload session uploadUUID if it was opened for
// repository name. A session is bound to its repository: completing it under
// another repository's URL would record the blob as uploaded there (#414).
func (ph *pushHandler) loadSession(uploadUUID, name string) (*uploadSession, bool) {
	val, ok := ph.sessions.Load(uploadUUID)
	if !ok {
		return nil, false
	}
	session := val.(*uploadSession)
	if session.name != name {
		return nil, false
	}
	return session, true
}

// handleBlobUploadInit handles POST /v2/{name}/blobs/uploads/
func (ph *pushHandler) handleBlobUploadInit(w http.ResponseWriter, r *http.Request, name string) {
	sessionUUID := uuid.New().String()
	ph.sessions.Store(sessionUUID, &uploadSession{
		uuid: sessionUUID,
		name: name,
	})

	w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/uploads/%s", name, sessionUUID))
	w.Header().Set("Docker-Upload-UUID", sessionUUID)
	w.Header().Set("Range", "0-0")
	w.WriteHeader(http.StatusAccepted)
}

// handleBlobUploadChunk handles PATCH /v2/{name}/blobs/uploads/{uuid}
// Accumulates chunked upload data into the session.
func (ph *pushHandler) handleBlobUploadChunk(w http.ResponseWriter, r *http.Request, name, uploadUUID string) {
	session, ok := ph.loadSession(uploadUUID, name)
	if !ok {
		http.Error(w, "upload session not found", http.StatusNotFound)
		return
	}

	const maxBlobSize = 2 << 30 // 2 GB
	chunk, err := io.ReadAll(io.LimitReader(r.Body, maxBlobSize))
	if err != nil {
		log.Error().Err(err).Msg("docker push: failed to read chunk")
		http.Error(w, "failed to read chunk", http.StatusInternalServerError)
		return
	}

	startOffset := len(session.data)
	session.data = append(session.data, chunk...)
	ph.sessions.Store(uploadUUID, session)

	w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/uploads/%s", name, uploadUUID))
	w.Header().Set("Docker-Upload-UUID", uploadUUID)
	w.Header().Set("Range", fmt.Sprintf("%d-%d", startOffset, len(session.data)-1))
	w.WriteHeader(http.StatusAccepted)
}

// handleBlobUploadComplete handles PUT /v2/{name}/blobs/uploads/{uuid}?digest=sha256:...
// Finalizes upload — combines accumulated PATCH data with any PUT body, verifies digest, stores.
func (ph *pushHandler) handleBlobUploadComplete(w http.ResponseWriter, r *http.Request, name, uploadUUID string) {
	digest := r.URL.Query().Get("digest")
	if digest == "" {
		adapter.WriteJSONError(w, http.StatusBadRequest, adapter.ErrorResponse{
			Error:  "missing digest",
			Reason: "digest query parameter is required",
		})
		return
	}

	session, ok := ph.loadSession(uploadUUID, name)
	if !ok {
		http.Error(w, "upload session not found", http.StatusNotFound)
		return
	}
	// Claim the session atomically: two concurrent completions of the same
	// upload must not both store it.
	if _, claimed := ph.sessions.LoadAndDelete(uploadUUID); !claimed {
		http.Error(w, "upload session not found", http.StatusNotFound)
		return
	}

	// Read any remaining body from the PUT request (monolithic or final chunk).
	const maxBlobSize = 2 << 30 // 2 GB
	putBody, err := io.ReadAll(io.LimitReader(r.Body, maxBlobSize))
	if err != nil {
		log.Error().Err(err).Msg("docker push: failed to read blob body")
		http.Error(w, "failed to read blob", http.StatusInternalServerError)
		return
	}

	// Combine accumulated PATCH data with PUT body.
	body := append(session.data, putBody...)

	// Verify digest.
	h := sha256.Sum256(body)
	computedDigest := "sha256:" + hex.EncodeToString(h[:])
	if computedDigest != digest {
		adapter.WriteJSONError(w, http.StatusBadRequest, adapter.ErrorResponse{
			Error:  "digest mismatch",
			Reason: fmt.Sprintf("computed %s, expected %s", computedDigest, digest),
		})
		return
	}

	// Store blob with a context detached from the client request so a client
	// disconnect mid-PUT does not abort the durable write.
	putCtx, cancel := adapter.PipelineContextFrom(r.Context())
	defer cancel()
	if err := ph.blobStore.Put(putCtx, digest, body); err != nil {
		log.Error().Err(err).Str("digest", digest).Msg("docker push: failed to store blob")
		http.Error(w, "failed to store blob", http.StatusInternalServerError)
		return
	}
	// The blob store is global and content-addressed; record the repository the
	// blob was uploaded to, which scopes blob HEAD and manifest references (#414).
	repo, err := EnsureRepository(ph.db, "", name, true)
	if err == nil {
		err = RecordBlobUpload(putCtx, ph.db, repo.ID, digest)
	}
	if err != nil {
		log.Error().Err(err).Str("digest", digest).Str("name", name).Msg("docker push: failed to record blob upload")
		http.Error(w, "failed to record blob", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/%s", name, digest))
	w.WriteHeader(http.StatusCreated)
}

// handleBlobHead handles HEAD /v2/{name}/blobs/{digest} for a push-allowed
// name. It answers 200 only for a blob uploaded to this repository (a layer,
// config or manifest pushed here, see docker_blob_uploads): the push client
// stats a blob right after uploading it and before deciding to skip an upload,
// so this stays an existence probe within the repository. A digest that exists
// only in another repository answers 404, so HEAD is not a global oracle for
// cross-repository mounts (#414). No bytes are delivered; layer GET is gated by
// serveInternalBlob.
func (ph *pushHandler) handleBlobHead(w http.ResponseWriter, r *http.Request, name, digest string) {
	repo, err := GetRepository(ph.db, "", name)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Error().Err(err).Str("name", name).Msg("docker push: repo lookup failed, failing closed")
		http.Error(w, "internal storage error", http.StatusServiceUnavailable)
		return
	}
	missing, err := MissingRepoBlobs(r.Context(), ph.db, repo.ID, []string{digest})
	if err != nil {
		log.Error().Err(err).Str("digest", digest).Msg("docker push: blob upload lookup failed, failing closed")
		http.Error(w, "internal storage error", http.StatusServiceUnavailable)
		return
	}
	if len(missing) > 0 {
		http.NotFound(w, r)
		return
	}
	size, err := ph.blobStore.Stat(r.Context(), digest)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Length", fmt.Sprintf("%d", size))
	w.Header().Set("Docker-Content-Digest", digest)
	w.WriteHeader(http.StatusOK)
}
