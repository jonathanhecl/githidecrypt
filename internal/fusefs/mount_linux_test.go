//go:build linux

package fusefs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func hasFUSEDeviceAndUnmount(t *testing.T) {
	t.Helper()
	f, err := os.OpenFile("/dev/fuse", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("skipping real FUSE mount test (/dev/fuse unavailable: %v)", err)
	}
	_ = f.Close()

	foundUnmount := false
	for _, bin := range []string{"fusermount3", "fusermount"} {
		if _, err := exec.LookPath(bin); err == nil {
			foundUnmount = true
			break
		}
	}
	if !foundUnmount {
		t.Skip("skipping real FUSE mount test (fusermount3/fusermount not found)")
	}
}

func runGitOnMount(t *testing.T, dir string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s failed: %v\n%s", strings.Join(args, " "), err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestLinuxFUSEMountGitWorkflowAndLockSemantics(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping real Linux FUSE mount test in -short mode")
	}
	hasFUSEDeviceAndUnmount(t)

	tmp := t.TempDir()
	cipherDir := filepath.Join(tmp, "cipher")
	mountDir := filepath.Join(tmp, "mnt")

	ks, params := testFuseKeySet(t, "linux-fuse-git-integration-secret")
	defer ks.Zero()

	if err := InitCipherDir(cipherDir, ks, params); err != nil {
		t.Fatal(err)
	}

	readyR, readyW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	readyFD, err := syscall.Dup(int(readyW.Fd()))
	_ = readyW.Close()
	if err != nil {
		_ = readyR.Close()
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	mountErrCh := make(chan error, 1)
	go func() {
		mountErrCh <- Mount(ctx, cipherDir, mountDir, ks, MountOptions{
			Foreground: true,
			ReadyFD:    readyFD,
		})
	}()

	// Wait for mount readiness.
	readyDone := make(chan error, 1)
	go func() {
		var b [1]byte
		_, rErr := readyR.Read(b[:])
		_ = readyR.Close()
		readyDone <- rErr
	}()

	select {
	case rErr := <-readyDone:
		if rErr != nil {
			cancel()
			_ = <-mountErrCh
			t.Fatalf("FUSE mount readiness failed: %v", rErr)
		}
	case mErr := <-mountErrCh:
		cancel()
		_ = readyR.Close()
		t.Fatalf("Mount exited early: %v", mErr)
	case <-time.After(10 * time.Second):
		cancel()
		_ = readyR.Close()
		t.Fatal("timed out waiting for FUSE mount")
	}

	unmounted := false
	defer func() {
		cancel()
		if !unmounted {
			select {
			case <-mountErrCh:
			case <-time.After(5 * time.Second):
				_ = Unmount(mountDir)
				<-mountErrCh
			}
		}
	}()

	// 1. Verify atomic O_CREATE|O_EXCL lockfile semantics directly on mount.
	lockPath := filepath.Join(mountDir, "index.lock")
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("create lockfile on mount: %v", err)
	}
	if _, err := lf.WriteString("locked"); err != nil {
		_ = lf.Close()
		t.Fatal(err)
	}
	if err := lf.Close(); err != nil {
		t.Fatal(err)
	}
	if lf2, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); !errors.Is(err, os.ErrExist) {
		if lf2 != nil {
			_ = lf2.Close()
		}
		t.Fatalf("expected ErrExist for duplicate O_EXCL on mount, got %v", err)
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}

	// 2. Verify unlinked-open-file POSIX read/write on mount.
	tmpOpenPath := filepath.Join(mountDir, "unlinked-open.dat")
	uf, err := os.OpenFile(tmpOpenPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uf.WriteString("before-unlink:"); err != nil {
		_ = uf.Close()
		t.Fatal(err)
	}
	if err := os.Remove(tmpOpenPath); err != nil {
		_ = uf.Close()
		t.Fatal(err)
	}
	if _, err := uf.WriteString("after-unlink"); err != nil {
		_ = uf.Close()
		t.Fatalf("write to unlinked open file on mount failed: %v", err)
	}
	if _, err := uf.Seek(0, io.SeekStart); err != nil {
		_ = uf.Close()
		t.Fatal(err)
	}
	gotUnlinked, err := io.ReadAll(uf)
	_ = uf.Close()
	if err != nil {
		t.Fatalf("read from unlinked open file on mount failed: %v", err)
	}
	if string(gotUnlinked) != "before-unlink:after-unlink" {
		t.Fatalf("unlinked open file content = %q", string(gotUnlinked))
	}

	// 3. Run real Git workflow with 120 nested files on the FUSE mount.
	runGitOnMount(t, mountDir, "init", "--initial-branch=main")
	runGitOnMount(t, mountDir, "config", "user.name", "FUSE Tester")
	runGitOnMount(t, mountDir, "config", "user.email", "fuse@example.com")

	for d := 0; d < 10; d++ {
		sub := filepath.Join(mountDir, "src", fmt.Sprintf("pkg%02d", d))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		for fIdx := 0; fIdx < 12; fIdx++ {
			p := filepath.Join(sub, fmt.Sprintf("secret_module_%02d.txt", fIdx))
			body := fmt.Sprintf("confidential-payload-%02d-%02d\n", d, fIdx)
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	runGitOnMount(t, mountDir, "add", ".")
	runGitOnMount(t, mountDir, "commit", "-m", "Add 120 encrypted workspace files")

	// Modify subset and commit again (exercises .git/index.lock create/write/rename and loose objects).
	for d := 0; d < 5; d++ {
		p := filepath.Join(mountDir, "src", fmt.Sprintf("pkg%02d", d), "secret_module_00.txt")
		if err := os.WriteFile(p, []byte(fmt.Sprintf("updated-payload-%02d\n", d)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runGitOnMount(t, mountDir, "add", ".")
	runGitOnMount(t, mountDir, "commit", "-m", "Update subset of files")

	if status := runGitOnMount(t, mountDir, "status", "--porcelain"); status != "" {
		t.Fatalf("expected clean git status on mount, got:\n%s", status)
	}
	runGitOnMount(t, mountDir, "fsck", "--full")

	// Cleanly unmount before auditing backing cipherDir.
	cancel()
	select {
	case mErr := <-mountErrCh:
		unmounted = true
		if mErr != nil {
			t.Fatalf("Mount returned error on shutdown: %v", mErr)
		}
	case <-time.After(10 * time.Second):
		_ = Unmount(mountDir)
		t.Fatal("timed out waiting for FUSE unmount")
	}

	// Verify zero plaintext paths or contents exist on cipherDir.
	if err := filepath.Walk(cipherDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if strings.Contains(path, "secret_module") || strings.Contains(path, "pkg00") {
			return fmt.Errorf("cipherDir leaked plaintext path %s", path)
		}
		if !info.IsDir() && info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err == nil && (bytes.Contains(data, []byte("confidential-payload")) || bytes.Contains(data, []byte("updated-payload"))) {
				return fmt.Errorf("cipherDir leaked plaintext payload in %s", path)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
