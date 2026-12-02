package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
)

func runStatus(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("status", stderr)
	remoteName := fs.String("remote", "origin", "Git remote name")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, err := resolveRemoteContext(".", *remoteName)
	if err != nil {
		return err
	}
	objFmt, err := gitexec.ObjectFormat(ctx.GitDir)
	if err != nil {
		objFmt = "unknown"
	}

	keyState := "locked"
	keyPath := crypto.LocalKeyPath(ctx.GitDir, *remoteName)
	if _, err := crypto.LoadLocalKey(ctx.GitDir, *remoteName); err == nil {
		keyState = "unlocked (" + keyPath + ")"
	} else if !errors.Is(err, os.ErrNotExist) {
		keyState = fmt.Sprintf("error (%v)", err)
	}

	helperPath, lookErr := exec.LookPath("git-remote-githidecrypt")
	helperStatus := "not found in PATH"
	if lookErr == nil {
		helperStatus = helperPath
	}

	_, _ = fmt.Fprintf(stdout, "Remote:        %s\n", *remoteName)
	_, _ = fmt.Fprintf(stdout, "ConfiguredURL: %s\n", ctx.RawURL)
	_, _ = fmt.Fprintf(stdout, "VaultURL:      %s\n", ctx.CleanURL)
	_, _ = fmt.Fprintf(stdout, "VaultBranch:   %s\n", ctx.VaultBranch)
	_, _ = fmt.Fprintf(stdout, "ObjectFormat:  %s\n", objFmt)
	_, _ = fmt.Fprintf(stdout, "KeyStatus:     %s\n", keyState)
	_, _ = fmt.Fprintf(stdout, "RemoteHelper:  %s\n", helperStatus)
	return nil
}

func runVerify(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("verify", stderr)
	remoteName := fs.String("remote", "origin", "Git remote name")
	passwordFile := fs.String("password-file", "", "Read passphrase from file if local key is locked")
	keyFile := fs.String("key-file", "", "Read 32+ byte binary key from file if local key is locked")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *passwordFile != "" && *keyFile != "" {
		return crypto.ErrConflictingKeySources
	}

	ctx, err := resolveRemoteContext(".", *remoteName)
	if err != nil {
		return err
	}

	store := vault.NewStore(ctx.GitDir, ctx.CleanURL, ctx.VaultBranch)
	snap, err := store.Sync()
	if err != nil {
		return err
	}
	if snap.Empty {
		return fmt.Errorf("remote %q vault is empty (no commits pushed yet)", *remoteName)
	}

	var ks *crypto.KeySet
	if rec, loadErr := crypto.LoadLocalKey(ctx.GitDir, *remoteName); loadErr == nil {
		ks, err = rec.DeriveLocalKeySet()
		if err != nil {
			return err
		}
	} else {
		secret, secErr := readSecretForCommand(*passwordFile, *keyFile, false, fmt.Sprintf("Enter githidecrypt passphrase for %s: ", *remoteName))
		if secErr != nil {
			return secErr
		}
		defer crypto.ZeroBytes(secret)
		var mk []byte
		mk, ks, err = deriveAndVerifyKeySet(secret, snap.Header)
		if err != nil {
			return err
		}
		crypto.ZeroBytes(mk)
	}
	defer ks.Zero()

	report, err := store.VerifyAll(snap, ks)
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "Vault verified OK\n")
	_, _ = fmt.Fprintf(stdout, "ObjectFormat: %s\n", report.ObjectFormat)
	_, _ = fmt.Fprintf(stdout, "Head:         %s\n", report.Head)
	_, _ = fmt.Fprintf(stdout, "Refs:         %d\n", report.RefCount)
	_, _ = fmt.Fprintf(stdout, "Objects:      %d\n", report.ObjectCount)
	return nil
}
