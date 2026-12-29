package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func resolveCredentialCache(ctx context.Context, explicit string, detect, disabled bool) (string, func() error, error) {
	noop := func() error { return nil }
	if disabled {
		return "", noop, nil
	}
	cache := explicit
	if cache == "" {
		cache = os.Getenv("KRB5CCNAME")
	}
	if cache == "" && detect {
		candidate := filepath.Join(os.TempDir(), fmt.Sprintf("krb5cc_%d", os.Getuid()))
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			cache = candidate
		}
		if cache == "" && runtime.GOOS == "darwin" {
			output, _ := exec.CommandContext(ctx, "klist", "-l").Output()
			cache = apiCacheFromList(string(output))
		}
	}
	if !strings.HasPrefix(cache, "API:") {
		return cache, noop, nil
	}
	return exportCredentialCache(ctx, cache, copyAPICache)
}

func apiCacheFromList(output string) string {
	var best string
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, ">>> Expired <<<") {
			continue
		}
		for _, field := range strings.Fields(line) {
			if !strings.HasPrefix(field, "API:") || field == "API:" {
				continue
			}
			if strings.HasPrefix(strings.TrimSpace(line), "*") {
				return field
			}
			if best == "" {
				best = field
			}
			break
		}
	}
	return best
}

type cacheCopyFunc func(context.Context, string, string) error

func copyAPICache(ctx context.Context, source, path string) error {
	// kcc uses the explicit FILE cache type for the exported credentials.
	// #nosec G204,G702 -- fixed executable and argv invocation; no shell interprets the cache identifier or destination
	return exec.CommandContext(ctx, "kcc", "copy", source, "FILE:"+path).Run()
}

func exportCredentialCache(ctx context.Context, source string, copyCache cacheCopyFunc) (string, func() error, error) {
	dir, err := os.MkdirTemp("", "psrp-credential-cache-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() error { return os.RemoveAll(dir) }
	path := filepath.Join(dir, "cache")
	if err := copyCache(ctx, source, path); err != nil {
		return "", nil, errors.Join(err, cleanup())
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, errors.Join(fmt.Errorf("exported credential cache is not a regular file"), err, cleanup())
	}
	if err := os.Chmod(path, 0600); err != nil {
		return "", nil, errors.Join(err, cleanup())
	}
	return path, cleanup, nil
}
