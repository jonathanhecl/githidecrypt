//go:build unix

package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func (s *Store) withShadowLock(fn func() error) error {
	lockPath := filepath.Clean(s.ShadowDir) + ".lock"
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return fmt.Errorf("vault: create shadow lock dir: %w", err)
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("vault: open shadow lock %s: %w", lockPath, err)
	}
	defer f.Close()

	for {
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return fmt.Errorf("vault: acquire shadow lock %s: %w", lockPath, err)
		}
		break
	}
	defer func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
	}()

	s.cleanStaleShadowLocks()
	return fn()
}
