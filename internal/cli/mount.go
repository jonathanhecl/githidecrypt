package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/fusefs"
)

type pipeKeyPayload struct {
	MasterKey string `json:"master_key"`
	Salt      string `json:"salt"`
}

func runMount(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("mount", stderr)
	initFlag := fs.Bool("init", false, "Initialize a new FUSE cipher directory if empty")
	foreground := fs.Bool("foreground", false, "Run FUSE server in the foreground")
	allowOther := fs.Bool("allow-other", false, "Allow other users to access the FUSE mount")
	debug := fs.Bool("debug", false, "Enable FUSE debug logging")
	passwordFile := fs.String("password-file", "", "Read passphrase from file")
	keyFile := fs.String("key-file", "", "Read 32+ byte binary key from file")
	askPassword := fs.Bool("password", false, "Prompt interactively for passphrase at runtime (can be combined with --key-file)")
	keyFD := fs.Int("key-fd", 0, "Internal: file descriptor carrying master key JSON")
	readyFD := fs.Int("ready-fd", 0, "Internal: file descriptor to signal mount readiness")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	if err := validateSecretFlags(*passwordFile, *keyFile, "", *askPassword); err != nil {
		return err
	}
	if fs.NArg() != 2 {
		return unexpectedArgsError(*askPassword && fs.NArg() > 2, "usage: githidecrypt mount [options] <cipher-dir> <mountpoint>")
	}

	cipherDir, err := filepath.Abs(fs.Arg(0))
	if err != nil {
		return err
	}
	mountpoint, err := filepath.Abs(fs.Arg(1))
	if err != nil {
		return err
	}

	if *keyFD > 0 {
		ks, err := readKeySetFromFD(*keyFD)
		if err != nil {
			return err
		}
		defer ks.Zero()
		return fusefs.Mount(context.Background(), cipherDir, mountpoint, ks, fusefs.MountOptions{
			Foreground: true,
			Debug:      *debug,
			AllowOther: *allowOther,
			ReadyFD:    *readyFD,
		})
	}

	var mk []byte
	var salt []byte
	var ks *crypto.KeySet

	hdr, loadErr := fusefs.LoadFuseHeader(cipherDir)
	if loadErr == nil {
		if *initFlag {
			return fmt.Errorf("cipher directory %s is already initialized", cipherDir)
		}
		secret, err := readSecretForCommand(*passwordFile, *keyFile, *askPassword, false, fmt.Sprintf("Enter passphrase for FUSE workspace %s: ", cipherDir))
		if err != nil {
			return err
		}
		defer crypto.ZeroBytes(secret)
		mk, ks, err = deriveAndVerifyKeySet(secret, hdr)
		if err != nil {
			return err
		}
		salt = hdr.KDFParams.Salt
	} else {
		if !errors.Is(loadErr, os.ErrNotExist) {
			return loadErr
		}
		// Check whether cipherDir exists and is non-empty when --init was not explicitly passed.
		if !*initFlag {
			if entries, err := os.ReadDir(cipherDir); err == nil && len(entries) > 0 {
				return fmt.Errorf("cipher directory %s is not empty and has no %s", cipherDir, fusefs.FuseHeaderFile)
			}
		}

		secret, err := readSecretForCommand(*passwordFile, *keyFile, *askPassword, true, "Enter new passphrase for FUSE workspace (min 12 chars; must be strong): ")
		if err != nil {
			return err
		}
		defer crypto.ZeroBytes(secret)

		params, err := crypto.DefaultArgon2Params()
		if err != nil {
			return err
		}
		mk, err = crypto.DeriveMasterKey(secret, params)
		if err != nil {
			return err
		}
		ks, err = crypto.DeriveKeySet(mk, params.Salt)
		if err != nil {
			crypto.ZeroBytes(mk)
			return err
		}
		salt = params.Salt
		if err := fusefs.InitCipherDir(cipherDir, ks, params); err != nil {
			ks.Zero()
			crypto.ZeroBytes(mk)
			return err
		}
	}
	defer crypto.ZeroBytes(mk)
	defer ks.Zero()

	if *foreground {
		_, _ = fmt.Fprintf(stdout, "Mounting %s at %s (foreground; Ctrl+C to unmount)\n", cipherDir, mountpoint)
		return fusefs.Mount(context.Background(), cipherDir, mountpoint, ks, fusefs.MountOptions{
			Foreground: true,
			Debug:      *debug,
			AllowOther: *allowOther,
		})
	}

	if runtime.GOOS != "linux" {
		return fusefs.Mount(context.Background(), cipherDir, mountpoint, ks, fusefs.MountOptions{})
	}

	if err := spawnBackgroundMount(cipherDir, mountpoint, mk, salt, *allowOther, *debug); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Mounted %s at %s\n", cipherDir, mountpoint)
	return nil
}

func readKeySetFromFD(fd int) (*crypto.KeySet, error) {
	f := os.NewFile(uintptr(fd), "key-fd")
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("mount: read key pipe: %w", err)
	}
	defer crypto.ZeroBytes(data)

	var payload pipeKeyPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("mount: decode key pipe: %w", err)
	}
	mk, err := base64.StdEncoding.DecodeString(payload.MasterKey)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(mk)
	salt, err := base64.StdEncoding.DecodeString(payload.Salt)
	if err != nil {
		return nil, err
	}
	return crypto.DeriveKeySet(mk, salt)
}

func spawnBackgroundMount(cipherDir, mountpoint string, mk, salt []byte, allowOther, debug bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}

	keyR, keyW, err := os.Pipe()
	if err != nil {
		return err
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		_ = keyR.Close()
		_ = keyW.Close()
		return err
	}

	childArgs := []string{"mount", "--foreground", "--key-fd", "3", "--ready-fd", "4"}
	if allowOther {
		childArgs = append(childArgs, "--allow-other")
	}
	if debug {
		childArgs = append(childArgs, "--debug")
	}
	childArgs = append(childArgs, cipherDir, mountpoint)

	cmd := exec.Command(exe, childArgs...)
	cmd.ExtraFiles = []*os.File{keyR, readyW}
	cmd.SysProcAttr = detachSysProcAttr()
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		_ = keyR.Close()
		_ = keyW.Close()
		_ = readyR.Close()
		_ = readyW.Close()
		return fmt.Errorf("mount: start background process: %w", err)
	}
	_ = keyR.Close()
	_ = readyW.Close()

	payload, err := json.Marshal(pipeKeyPayload{
		MasterKey: base64.StdEncoding.EncodeToString(mk),
		Salt:      base64.StdEncoding.EncodeToString(salt),
	})
	if err != nil {
		_ = keyW.Close()
		_ = readyR.Close()
		return err
	}
	defer crypto.ZeroBytes(payload)

	_, _ = keyW.Write(payload)
	_ = keyW.Close()

	readyCh := make(chan error, 1)
	go func() {
		var buf [1]byte
		_, rErr := readyR.Read(buf[:])
		_ = readyR.Close()
		readyCh <- rErr
	}()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	select {
	case rErr := <-readyCh:
		if rErr != nil {
			return fmt.Errorf("mount: background mount failed before ready: %w", rErr)
		}
		return nil
	case wErr := <-waitCh:
		return fmt.Errorf("mount: background process exited unexpectedly: %w", wErr)
	case <-time.After(10 * time.Second):
		return errors.New("mount: timed out waiting for FUSE mount readiness")
	}
}

func runUmount(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("umount", stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: githidecrypt umount <mountpoint>")
	}
	mountpoint := fs.Arg(0)
	if err := fusefs.Unmount(mountpoint); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Unmounted %s\n", mountpoint)
	return nil
}
