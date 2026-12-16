package azureblob

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// Against a real backend: per-file Maven IDs nest under the legacy GAV ID's
// prefix; Get and Delete of one ID must only ever touch that ID's own object
// (#411).
func TestAzureBlobStore_NestedIDs_GetAndDeleteOnlyOwnObject(t *testing.T) {
	if os.Getenv("SHIELDOO_AZURITE_CONN") == "" {
		t.Skip("SHIELDOO_AZURITE_CONN not set (Azurite / Azure connection string)")
	}
	store, err := NewAzureBlobStore(config.AzureBlobConfig{
		ContainerName: "shieldoo-it", ConnectionStrEnv: "SHIELDOO_AZURITE_CONN",
		Prefix: fmt.Sprintf("it%d", time.Now().UnixNano()),
	})
	require.NoError(t, err)
	ctx := context.Background()

	put := func(id, content string) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "f")
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
		require.NoError(t, store.Put(ctx, scanner.Artifact{ID: id, Ecosystem: scanner.EcosystemMaven, Name: "g:a", Version: "1.0"}, p))
	}
	read := func(id string) (string, error) {
		t.Helper()
		p, err := store.Get(ctx, id)
		if err != nil {
			return "", err
		}
		b, err := os.ReadFile(p)
		return string(b), err
	}

	put("maven:g:a:1.0:a-1.0.jar", "main jar")
	put("maven:g:a:1.0:a-1.0-sources.jar", "sources jar")

	_, err = read("maven:g:a:1.0")
	assert.ErrorIs(t, err, cache.ErrNotFound, "legacy GAV ID must not resolve to a per-file object")
	got, err := read("maven:g:a:1.0:a-1.0-sources.jar")
	require.NoError(t, err)
	assert.Equal(t, "sources jar", got)

	put("maven:g:a:1.0", "legacy gav object")
	got, err = read("maven:g:a:1.0")
	require.NoError(t, err)
	assert.Equal(t, "legacy gav object", got)

	require.NoError(t, store.Delete(ctx, "maven:g:a:1.0"))
	_, err = read("maven:g:a:1.0")
	assert.ErrorIs(t, err, cache.ErrNotFound)
	for id, want := range map[string]string{"maven:g:a:1.0:a-1.0.jar": "main jar", "maven:g:a:1.0:a-1.0-sources.jar": "sources jar"} {
		got, err := read(id)
		require.NoError(t, err, id)
		assert.Equal(t, want, got, "deleting the legacy GAV ID must keep %s", id)
	}
	require.NoError(t, store.Delete(ctx, "maven:g:a:1.0:a-1.0.jar"))
	require.NoError(t, store.Delete(ctx, "maven:g:a:1.0:a-1.0-sources.jar"))
}
