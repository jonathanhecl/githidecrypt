//go:build !unix

package fusefs

import (
	"os"
	"path/filepath"
)

type fileLockKey struct {
	path string
}

func fileLockKeyForStat(_ os.FileInfo, fallbackPath string) fileLockKey {
	return fileLockKey{path: filepath.Clean(fallbackPath)}
}
