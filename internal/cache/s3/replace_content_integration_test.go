package s3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// Against a real backend: a Put with new content for an existing ID (a Docker
// tag moved by sync) must replace the old object. The key embeds the content
// sha256 and Get returns the first direct child, so a leftover old object
// with the smaller sha would be served for the new DB sha256 and end in an
// integrity quarantine (#416).
func TestS3CacheStore_PutNewContent_RemovesOldObject(t *testing.T) {
	endpoint := os.Getenv("SGW_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("SGW_TEST_S3_ENDPOINT not set")
	}
	store, err := NewS3CacheStore(config.S3CacheConfig{
		Bucket: os.Getenv("SGW_TEST_S3_BUCKET"), Region: "us-east-1", Endpoint: endpoint, ForcePathStyle: true,
		Prefix: fmt.Sprintf("it%d", time.Now().UnixNano()), AccessKeyEnv: "SGW_TEST_S3_ACCESS_KEY", SecretKeyEnv: "SGW_TEST_S3_SECRET_KEY",
	})
	require.NoError(t, err)
	ctx := context.Background()
	shaOf := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	oldC, newC := "manifest one", "manifest two"
	if shaOf(oldC) > shaOf(newC) {
		oldC, newC = newC, oldC // the old object must sort first
	}
	id := "docker:_pull_docker.io_slibrary_snginx:latest"
	for _, c := range []string{oldC, newC} {
		p := filepath.Join(t.TempDir(), "m")
		require.NoError(t, os.WriteFile(p, []byte(c), 0o600))
		require.NoError(t, store.Put(ctx, scanner.Artifact{ID: id, Ecosystem: scanner.EcosystemDocker, SHA256: shaOf(c)}, p))
	}
	got, err := store.Get(ctx, id)
	require.NoError(t, err)
	b, err := os.ReadFile(got)
	require.NoError(t, err)
	assert.Equal(t, newC, string(b), "Get served the replaced content")
	require.NoError(t, store.Delete(ctx, id))
}
