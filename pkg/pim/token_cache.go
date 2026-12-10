/*
Copyright © 2026 netr0m <netr0m@pm.me>
*/
package pim

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	msalcache "github.com/AzureAD/microsoft-authentication-extensions-for-go/cache"
	"github.com/AzureAD/microsoft-authentication-extensions-for-go/cache/accessor"
	filecache "github.com/AzureAD/microsoft-authentication-extensions-for-go/cache/accessor/file"
	msalcacheapi "github.com/AzureAD/microsoft-authentication-library-for-go/apps/cache"
)

func graphTokenCachePath(unencryptedCache bool) (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("failed to determine user cache directory: %w", err)
	}
	filename := "msal_cache_metadata"
	if unencryptedCache {
		filename = "msal_cache.json"
	}
	return filepath.Join(dir, "az-pim-cli", filename), nil
}

func graphTokenCacheStorage(cachePath string) (accessor.Accessor, error) {
	storageName := "az-pim-cli"
	if runtime.GOOS == "windows" {
		storageName = filepath.Join(filepath.Dir(cachePath), "msal_cache.dpapi")
	}

	storage, err := accessor.New(storageName)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize encrypted token storage: %w", err)
	}
	return storage, nil
}

func newGraphTokenCache(cachePath string, unencryptedCache bool) (msalcacheapi.ExportReplace, error) {
	if unencryptedCache {
		storage, err := filecache.New(cachePath)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize plaintext token storage: %w", err)
		}
		return newGraphTokenCacheWithStorage(plaintextGraphTokenCacheMetadataPath(cachePath), storage)
	}
	storage, err := graphTokenCacheStorage(cachePath)
	if err != nil {
		return nil, err
	}
	return newGraphTokenCacheWithStorage(cachePath, storage)
}

func newGraphTokenCacheWithStorage(cachePath string, storage accessor.Accessor) (msalcacheapi.ExportReplace, error) {
	if err := os.MkdirAll(filepath.Dir(cachePath), 0o700); err != nil {
		return nil, fmt.Errorf("failed to create token cache directory: %w", err)
	}

	tokenCache, err := msalcache.New(storage, cachePath)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize token cache: %w", err)
	}
	return tokenCache, nil
}

func plaintextGraphTokenCacheMetadataPath(cachePath string) string {
	return cachePath + ".metadata"
}

func ClearGraphTokenCache(unencryptedCache bool) error {
	path, err := graphTokenCachePath(unencryptedCache)
	if err != nil {
		return err
	}
	if unencryptedCache {
		return clearPlaintextGraphTokenCache(path)
	}
	storage, err := graphTokenCacheStorage(path)
	if err != nil {
		return err
	}
	return clearGraphTokenCache(path, storage)
}

func clearPlaintextGraphTokenCache(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to clear token cache file: %w", err)
	}
	return clearGraphTokenCacheMetadata(plaintextGraphTokenCacheMetadataPath(path))
}

func clearGraphTokenCache(path string, storage accessor.Accessor) error {
	if err := storage.Delete(context.Background()); err != nil {
		return fmt.Errorf("failed to clear encrypted token cache: %w", err)
	}
	if err := clearGraphTokenCacheMetadata(path); err != nil {
		return err
	}
	return nil
}

func clearGraphTokenCacheMetadata(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to remove token cache metadata: %w", err)
	}
	return nil
}
