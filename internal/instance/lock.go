// Package instance prevents two trusted runtimes from opening shared service
// state, even when their network listeners use different ports. Kernel-owned
// locks are released after process death; lock files are never deleted.
package instance

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

type Lock struct {
	releases []func() error
	once     sync.Once
	err      error
}

// Acquire obtains every requested lock non-blockingly, rolling back all acquired
// locks if any resource is unavailable. Callers must include their data directory
// and each shared database, not merely the configured network port.
func Acquire(paths ...string) (*Lock, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("instance: at least one lock path is required")
	}
	unique := make(map[string]bool)
	var normalized []string
	for _, path := range paths {
		if strings.TrimSpace(path) == "" {
			return nil, fmt.Errorf("instance: empty lock path")
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("instance: invalid lock path")
		}
		if err := os.MkdirAll(filepath.Dir(absolute), 0700); err != nil {
			return nil, fmt.Errorf("instance: create lock directory: %w", err)
		}
		// Resolve directory aliases before deduplication. Windows additionally
		// requires case folding because normal filesystem names are insensitive.
		parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
		if err != nil {
			return nil, fmt.Errorf("instance: resolve lock directory: %w", err)
		}
		absolute = filepath.Join(parent, filepath.Base(absolute))
		key := absolute
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if !unique[key] {
			unique[key] = true
			normalized = append(normalized, absolute)
		}
	}
	sort.Strings(normalized)
	lock := &Lock{}
	for _, path := range normalized {
		release, err := acquireFile(path)
		if err != nil {
			lock.Close()
			return nil, fmt.Errorf("instance: shared state is already locked or unavailable: %w", err)
		}
		lock.releases = append(lock.releases, release)
	}
	return lock, nil
}

func (l *Lock) Close() error {
	if l == nil {
		return nil
	}
	l.once.Do(func() {
		for i := len(l.releases) - 1; i >= 0; i-- {
			if err := l.releases[i](); err != nil && l.err == nil {
				l.err = err
			}
		}
	})
	return l.err
}
