/*
Copyright © 2026 netr0m <netr0m@pm.me>
*/
package pim

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/AzureAD/microsoft-authentication-extensions-for-go/cache/accessor"
	msalcacheapi "github.com/AzureAD/microsoft-authentication-library-for-go/apps/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mockTokenStorage struct {
	data    []byte
	deleted bool
}

func (s *mockTokenStorage) Read(context.Context) ([]byte, error) {
	return s.data, nil
}

func (s *mockTokenStorage) Write(_ context.Context, data []byte) error {
	s.data = data
	return nil
}

func (s *mockTokenStorage) Delete(context.Context) error {
	s.deleted = true
	return nil
}

var _ accessor.Accessor = (*mockTokenStorage)(nil)

type testCacheUnmarshaler struct {
	data []byte
}

func (u *testCacheUnmarshaler) Unmarshal(data []byte) error {
	u.data = data
	return nil
}

func TestUnencryptedGraphTokenCacheReadsLegacyFile(t *testing.T) {
	cachePath := filepath.Join(t.TempDir(), "msal_cache.json")
	want := []byte(`{"accounts":["existing-account"],"tokens":["existing-token"]}`)
	require.NoError(t, os.WriteFile(cachePath, want, 0o600))

	tokenCache, err := newGraphTokenCache(cachePath, true)
	require.NoError(t, err)
	got := &testCacheUnmarshaler{}
	err = tokenCache.Replace(context.Background(), got, msalcacheapi.ReplaceHints{})
	require.NoError(t, err)
	assert.Equal(t, want, got.data)
}

func TestClearGraphTokenCache(t *testing.T) {
	cachePath := filepath.Join(t.TempDir(), "az-pim-cli", "msal_cache_metadata")
	assert.NoError(t, os.MkdirAll(filepath.Dir(cachePath), 0o700))
	assert.NoError(t, os.WriteFile(cachePath, nil, 0o600))

	storage := &mockTokenStorage{}
	assert.NoError(t, clearGraphTokenCache(cachePath, storage))
	assert.True(t, storage.deleted, "expected encrypted token cache to be deleted")
	_, err := os.Stat(cachePath)
	assert.True(t, os.IsNotExist(err), "expected cache metadata to be removed")
}

func TestClearGraphTokenCacheNoFilesIsNotAnError(t *testing.T) {
	cachePath := filepath.Join(t.TempDir(), "az-pim-cli", "msal_cache_metadata")
	storage := &mockTokenStorage{}
	assert.NoError(t, clearGraphTokenCache(cachePath, storage))
	assert.True(t, storage.deleted, "expected encrypted token cache to be deleted")
}

func TestClearPlaintextGraphTokenCache(t *testing.T) {
	cachePath := filepath.Join(t.TempDir(), "msal_cache.json")
	metadataPath := plaintextGraphTokenCacheMetadataPath(cachePath)
	require.NoError(t, os.WriteFile(cachePath, []byte("cache data"), 0o600))
	require.NoError(t, os.WriteFile(metadataPath, nil, 0o600))

	require.NoError(t, clearPlaintextGraphTokenCache(cachePath))
	_, err := os.Stat(cachePath)
	assert.True(t, os.IsNotExist(err), "expected cache file to be removed")
	_, err = os.Stat(metadataPath)
	assert.True(t, os.IsNotExist(err), "expected cache metadata to be removed")
}
