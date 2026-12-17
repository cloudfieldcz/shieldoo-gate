package docker_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/docker"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// uploadBlob pushes content as a blob to repo name and returns its digest.
func (f *pushedImage) uploadBlob(t *testing.T, name string, content []byte) string {
	t.Helper()
	sum := sha256.Sum256(content)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	w := f.serve(t, http.MethodPost, "/v2/"+name+"/blobs/uploads/", nil, nil)
	require.Equal(t, http.StatusAccepted, w.Code)
	w = f.serve(t, http.MethodPut, w.Header().Get("Location")+"?digest="+digest, nil, content)
	require.Equal(t, http.StatusCreated, w.Code)
	return digest
}

func imageManifest(layers ...string) []byte {
	body := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[`
	for i, l := range layers {
		if i > 0 {
			body += ","
		}
		body += fmt.Sprintf(`{"digest":%q}`, l)
	}
	return []byte(body + "]}")
}

// HEAD right after an upload (the push client's post-commit stat) answers 200.
func TestDockerPushBlobHead_AfterUploadSameRepo_Returns200(t *testing.T) {
	f := setupPushedImage(t)
	d := f.uploadBlob(t, "myteam/other", []byte("fresh layer"))
	w := f.serve(t, http.MethodHead, "/v2/myteam/other/blobs/"+d, nil, nil)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, d, w.Header().Get("Docker-Content-Digest"))
}

// #414 PoC: a layer pushed to myteam/myapp is not visible from another repo,
// and a manifest there cannot reference it without uploading it.
func TestDockerPushCrossRepo_ForeignLayer_HeadNotFoundAndManifestRejected(t *testing.T) {
	f := setupPushedImage(t)

	assert.Equal(t, http.StatusNotFound, f.serve(t, http.MethodHead, "/v2/evil/x/blobs/"+f.layer, nil, nil).Code, "blob HEAD is not a global oracle")

	w := f.serve(t, http.MethodPut, "/v2/evil/x/manifests/1", nil, imageManifest(f.layer))
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "MANIFEST_BLOB_UNKNOWN")
	assert.Contains(t, w.Body.String(), f.layer)

	var n int
	require.NoError(t, f.db.QueryRow(`SELECT COUNT(*) FROM docker_tags WHERE tag = '1'`).Scan(&n))
	assert.Zero(t, n, "rejected manifest must not create a tag")
	// evil/x holds nothing, so it is not a known internal repository: a blob
	// GET there resolves upstream and can never reach teamA's bytes, which are
	// referenced only in myteam/myapp.
	_, err := docker.GetKnownInternalRepository(context.Background(), f.db, "evil/x")
	assert.ErrorIs(t, err, sql.ErrNoRows)
}

// Uploading the same bytes to the second repo makes the layer usable there.
func TestDockerPushCrossRepo_LayerUploadedToTarget_Accepted(t *testing.T) {
	f := setupPushedImage(t)
	d := f.uploadBlob(t, "evil/x", []byte("pushed layer bytes"))
	require.Equal(t, f.layer, d)
	assert.Equal(t, http.StatusOK, f.serve(t, http.MethodHead, "/v2/evil/x/blobs/"+d, nil, nil).Code)
	assert.Equal(t, http.StatusCreated, f.serve(t, http.MethodPut, "/v2/evil/x/manifests/1", nil, imageManifest(d)).Code)
	assert.Equal(t, http.StatusOK, f.serve(t, http.MethodGet, "/v2/evil/x/blobs/"+d, nil, nil).Code)
}

// Re-pushing a fixed image that shares a base layer with a quarantined image
// in the same repo: HEAD of the base layer answers 200 (client skips the
// upload) and the manifest is accepted.
func TestDockerPushSharedBaseLayer_QuarantinedSibling_RepushWorks(t *testing.T) {
	f := setupPushedImage(t)
	f.setStatus(t, model.StatusQuarantined, model.SoftReason("flagged"))

	assert.Equal(t, http.StatusOK, f.serve(t, http.MethodHead, "/v2/myteam/myapp/blobs/"+f.layer, nil, nil).Code)
	top := f.uploadBlob(t, "myteam/myapp", []byte("fixed top layer"))
	assert.Equal(t, http.StatusCreated, f.serve(t, http.MethodPut, "/v2/myteam/myapp/manifests/v2.0", nil, imageManifest(f.layer, top)).Code)
	assert.Equal(t, http.StatusOK, f.serve(t, http.MethodGet, "/v2/myteam/myapp/blobs/"+f.layer, f.projectB, nil).Code, "base layer served through the clean v2.0")
}

// A manifest list may reference child manifests pushed by digest to the repo.
func TestDockerPushManifestList_ChildPushedByDigest_Accepted(t *testing.T) {
	f := setupPushedImage(t)
	index := []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"digest":%q}]}`, f.digest))
	assert.Equal(t, http.StatusCreated, f.serve(t, http.MethodPut, "/v2/myteam/myapp/manifests/multi", nil, index).Code)

	w := f.serve(t, http.MethodPut, "/v2/evil/x/manifests/multi", nil, index)
	assert.Equal(t, http.StatusBadRequest, w.Code, "child manifest of another repo")
}

// #414 part 2: moving a tag to a new manifest drops the old manifest's layer
// refs, so the old layers are not served through the new tag's status.
func TestDockerPushTagMove_OldLayersNotServable(t *testing.T) {
	f := setupPushedImage(t)
	newLayer := f.uploadBlob(t, "myteam/myapp", []byte("replacement layer"))
	require.Equal(t, http.StatusCreated, f.serve(t, http.MethodPut, "/v2/myteam/myapp/manifests/v1.0", nil, imageManifest(newLayer)).Code)

	assert.Equal(t, http.StatusNotFound, f.serve(t, http.MethodGet, "/v2/myteam/myapp/blobs/"+f.layer, f.projectB, nil).Code)
	assert.Equal(t, http.StatusOK, f.serve(t, http.MethodGet, "/v2/myteam/myapp/blobs/"+newLayer, f.projectB, nil).Code)
}

func TestDockerPushBlobHead_InvalidName_Returns400(t *testing.T) {
	f := setupPushedImage(t)
	w := f.serve(t, http.MethodHead, "/v2/myteam/My..App/blobs/"+f.layer, nil, nil)
	assert.Equal(t, http.StatusBadRequest, w.Code)
}

// Round 1, important 1: when recording the new manifest's layer refs fails,
// the push fails and nothing moves — the old (soft-quarantined) manifest's
// layers must not end up under a CLEAN status.
func TestDockerPushTagMove_RecordRefsFails_Returns500AndOldLayersStayBlocked(t *testing.T) {
	f := setupPushedImage(t)
	f.setStatus(t, model.StatusQuarantined, model.SoftReason("flagged"))
	newLayer := f.uploadBlob(t, "myteam/myapp", []byte("replacement layer"))
	_, err := f.db.Exec(`CREATE TRIGGER fail_blob_refs BEFORE INSERT ON docker_blob_refs BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	require.NoError(t, err)

	w := f.serve(t, http.MethodPut, "/v2/myteam/myapp/manifests/v1.0", nil, imageManifest(newLayer))
	assert.Equal(t, http.StatusInternalServerError, w.Code)

	var status, digest string
	require.NoError(t, f.db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = ?`, f.artifact).Scan(&status))
	assert.Equal(t, string(model.StatusQuarantined), status, "status must not turn CLEAN when the refs are not replaced")
	require.NoError(t, f.db.QueryRow(`SELECT manifest_digest FROM docker_tags WHERE tag = 'v1.0'`).Scan(&digest))
	assert.Equal(t, f.digest, digest, "tag must not move")
	assert.Equal(t, http.StatusNotFound, f.serve(t, http.MethodGet, "/v2/myteam/myapp/blobs/"+f.layer, f.projectB, nil).Code)
}

// The refs are replaced before the new status is written: when the status
// write fails after the refs moved, the new layers sit under the old
// (blocking) status — fail closed.
func TestDockerPushTagMove_StatusWriteFails_Returns500AndFailsClosed(t *testing.T) {
	f := setupPushedImage(t)
	f.setStatus(t, model.StatusQuarantined, model.SoftReason("flagged"))
	newLayer := f.uploadBlob(t, "myteam/myapp", []byte("replacement layer"))
	_, err := f.db.Exec(`CREATE TRIGGER fail_status BEFORE UPDATE ON artifact_status BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	require.NoError(t, err)

	w := f.serve(t, http.MethodPut, "/v2/myteam/myapp/manifests/v1.0", nil, imageManifest(newLayer))
	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Equal(t, http.StatusNotFound, f.serve(t, http.MethodGet, "/v2/myteam/myapp/blobs/"+f.layer, f.projectB, nil).Code)
	assert.Equal(t, http.StatusNotFound, f.serve(t, http.MethodGet, "/v2/myteam/myapp/blobs/"+newLayer, f.projectB, nil).Code)
}

// Round 1, important 2: two internal repositories whose names collided under
// the legacy safe-name scheme (team_a/app and team/a_app) must not share an
// artifact status. A clean push to one must not lift the other's quarantine.
func TestDockerPushSafeNameCollision_CleanPushDoesNotLiftOtherRepoQuarantine(t *testing.T) {
	f := setupPushedImage(t)
	l1 := f.uploadBlob(t, "team_a/app", []byte("team a layer"))
	require.Equal(t, http.StatusCreated, f.serve(t, http.MethodPut, "/v2/team_a/app/manifests/1.0", nil, imageManifest(l1)).Code)
	_, err := f.db.Exec(`UPDATE artifact_status SET status = 'QUARANTINED', quarantine_reason = ? WHERE artifact_id = ?`,
		model.SoftReason("flagged"), "docker:"+docker.MakeSafeName("", "team_a/app")+":1.0")
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, f.serve(t, http.MethodGet, "/v2/team_a/app/manifests/1.0", f.projectB, nil).Code)

	l2 := f.uploadBlob(t, "team/a_app", []byte("attacker layer"))
	require.Equal(t, http.StatusCreated, f.serve(t, http.MethodPut, "/v2/team/a_app/manifests/1.0", nil, imageManifest(l2)).Code)

	assert.Equal(t, http.StatusForbidden, f.serve(t, http.MethodGet, "/v2/team_a/app/manifests/1.0", f.projectB, nil).Code, "team_a/app stays quarantined")
	assert.Equal(t, http.StatusNotFound, f.serve(t, http.MethodGet, "/v2/team_a/app/blobs/"+l1, f.projectB, nil).Code)
	assert.Equal(t, http.StatusOK, f.serve(t, http.MethodGet, "/v2/team/a_app/manifests/1.0", f.projectB, nil).Code)
}

// Round 1 minors.

func TestDockerPushUploadSession_OtherRepoURL_Rejected(t *testing.T) {
	f := setupPushedImage(t)
	content := []byte("session bound layer")
	sum := sha256.Sum256(content)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	w := f.serve(t, http.MethodPost, "/v2/evil/x/blobs/uploads/", nil, nil)
	require.Equal(t, http.StatusAccepted, w.Code)
	uuid := w.Header().Get("Docker-Upload-UUID")

	assert.Equal(t, http.StatusNotFound, f.serve(t, http.MethodPatch, "/v2/myteam/myapp/blobs/uploads/"+uuid, nil, content).Code)
	assert.Equal(t, http.StatusNotFound, f.serve(t, http.MethodPut, "/v2/myteam/myapp/blobs/uploads/"+uuid+"?digest="+digest, nil, content).Code)
	assert.Equal(t, http.StatusNotFound, f.serve(t, http.MethodHead, "/v2/myteam/myapp/blobs/"+digest, nil, nil).Code)
	// The session still works for its own repository.
	assert.Equal(t, http.StatusCreated, f.serve(t, http.MethodPut, "/v2/evil/x/blobs/uploads/"+uuid+"?digest="+digest, nil, content).Code)
}

func TestDockerPushManifestPutByDigest_DigestMismatch_Returns400(t *testing.T) {
	f := setupPushedImage(t)
	body := imageManifest(f.layer)
	w := f.serve(t, http.MethodPut, "/v2/myteam/myapp/manifests/sha256:0000000000000000000000000000000000000000000000000000000000000000", nil, body)
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "DIGEST_INVALID")

	sum := sha256.Sum256(body)
	assert.Equal(t, http.StatusCreated, f.serve(t, http.MethodPut, "/v2/myteam/myapp/manifests/sha256:"+hex.EncodeToString(sum[:]), nil, body).Code)
}

func TestDockerPushManifest_KnownRepoUnknownRef_Returns404NoUpstream(t *testing.T) {
	f := setupPushedImage(t)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, ref := range []string{"nope", "sha256:1111111111111111111111111111111111111111111111111111111111111111"} {
			w := f.serve(t, method, "/v2/myteam/myapp/manifests/"+ref, nil, nil)
			assert.Equal(t, http.StatusNotFound, w.Code, "%s %s", method, ref)
			if method == http.MethodGet {
				assert.Contains(t, w.Body.String(), "MANIFEST_UNKNOWN", ref)
			}
		}
	}
	var n int
	require.NoError(t, f.db.QueryRow(`SELECT COUNT(*) FROM docker_repositories WHERE registry <> ''`).Scan(&n))
	assert.Zero(t, n, "no pull-through repository row: the request never went upstream")
}

func TestDockerPushManifest_TooManyReferences_Returns400(t *testing.T) {
	f := setupPushedImage(t)
	layers := make([]string, docker.MaxManifestBlobRefs+1)
	for i := range layers {
		layers[i] = fmt.Sprintf("sha256:%064x", i)
	}
	w := f.serve(t, http.MethodPut, "/v2/myteam/myapp/manifests/big", nil, imageManifest(layers...))
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "MANIFEST_INVALID")
}

// Round 2, minor 1: on a clean push the tag moves before the status. If the
// tag move fails, the status must stay on the old (soft-quarantined) manifest,
// so its manifest JSON is not served under the new clean verdict.
func TestDockerPushTagMove_TagWriteFails_Returns500AndOldManifestStaysRefused(t *testing.T) {
	f := setupPushedImage(t)
	f.setStatus(t, model.StatusQuarantined, model.SoftReason("flagged"))
	newLayer := f.uploadBlob(t, "myteam/myapp", []byte("replacement layer"))
	_, err := f.db.Exec(`CREATE TRIGGER fail_tag BEFORE UPDATE ON docker_tags BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	require.NoError(t, err)

	assert.Equal(t, http.StatusInternalServerError, f.serve(t, http.MethodPut, "/v2/myteam/myapp/manifests/v1.0", nil, imageManifest(newLayer)).Code)
	var status string
	require.NoError(t, f.db.QueryRow(`SELECT status FROM artifact_status WHERE artifact_id = ?`, f.artifact).Scan(&status))
	assert.Equal(t, string(model.StatusQuarantined), status)
	assert.Equal(t, http.StatusForbidden, f.serve(t, http.MethodGet, "/v2/myteam/myapp/manifests/v1.0", f.projectB, nil).Code)
}
