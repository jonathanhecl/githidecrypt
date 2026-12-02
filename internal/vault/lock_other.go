//go:build !unix

package vault

import (
	"path/filepath"
	"sync"
)

var (
	shadowMemLocksMu sync.Mutex
	shadowMemLocks   = make(map[string]*sync.Mutex)
)

func (s *Store) withShadowLock(fn func() error) error {
	key := filepath.Clean(s.ShadowDir)
	shadowMemLocksMu.Lock()
	mu, ok := shadowMemLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		shadowMemLocks[key] = mu
	}
	shadowMemLocksMu.Unlock()

	mu.Lock()
	defer mu.Unlock()

	s.cleanStaleShadowLocks()
	return fn()
}
