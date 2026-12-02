//go:build unix

package fusefs

import (
	"os"
	"path/filepath"
	"syscall"
)

type fileLockKey struct {
	dev      uint64
	ino      uint64
	fallback string
}

func fileLockKeyForStat(info os.FileInfo, fallbackPath string) fileLockKey {
	if info != nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
			return fileLockKey{
				dev: uint64(st.Dev),
				ino: uint64(st.Ino),
			}
		}
	}
	return fileLockKey{fallback: filepath.Clean(fallbackPath)}
}
