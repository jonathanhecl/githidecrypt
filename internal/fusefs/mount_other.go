//go:build !linux

package fusefs

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
)

// ErrFUSEUnsupported is returned when FUSE mounting is invoked on a non-Linux platform.
var ErrFUSEUnsupported = errors.New("FUSE mount is only supported on Linux (/dev/fuse); normal git-remote-githidecrypt workflow works on all platforms without FUSE")

// Mount returns ErrFUSEUnsupported on non-Linux operating systems.
func Mount(ctx context.Context, cipherDir, mountpoint string, ks *crypto.KeySet, opts MountOptions) error {
	return ErrFUSEUnsupported
}

// Unmount attempts to invoke the system umount utility or returns ErrFUSEUnsupported.
func Unmount(mountpoint string) error {
	absMnt, err := filepath.Abs(mountpoint)
	if err != nil {
		return err
	}
	umountPath, lookErr := exec.LookPath("umount")
	if lookErr != nil {
		return ErrFUSEUnsupported
	}
	out, err := exec.Command(umountPath, absMnt).CombinedOutput()
	if err != nil {
		return fmt.Errorf("umount %s: %v (%s)", absMnt, err, string(out))
	}
	return nil
}
