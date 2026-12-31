package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
)

func runKeygen(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("keygen", stderr)
	outPath := fs.String("out", "", "Output path for the generated 32-byte binary key file")
	force := fs.Bool("force", false, "Overwrite existing key file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	target := *outPath
	if target == "" && fs.NArg() == 1 {
		target = fs.Arg(0)
	}
	if target == "" {
		return fmt.Errorf("usage: githidecrypt keygen --out <path> [--force]")
	}

	if err := crypto.GenerateKeyFile(target, *force); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Generated 32-byte key file at %s (mode 0600)\n", target)
	return nil
}

func runUnlock(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("unlock", stderr)
	remoteName := fs.String("remote", "origin", "Git remote name")
	passwordFile := fs.String("password-file", "", "Read passphrase from file")
	keyFile := fs.String("key-file", "", "Read 32+ byte binary key from file")
	askPassword := fs.Bool("password", false, "Prompt interactively for passphrase at runtime (can be combined with --key-file)")
	recoveryKeyFile := fs.String("recovery-key-file", "", "Read formatted recovery key (GHC1-...) from file")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	if err := validateSecretFlags(*passwordFile, *keyFile, *recoveryKeyFile, *askPassword); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return unexpectedArgsError(*askPassword, "usage: githidecrypt unlock [options]")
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
		return fmt.Errorf("remote %q has no initialized githidecrypt vault yet", *remoteName)
	}

	mk, ks, err := unlockKeySetFromHeader(snap.Header, *passwordFile, *keyFile, *recoveryKeyFile, *askPassword, fmt.Sprintf("Enter githidecrypt passphrase for %s: ", *remoteName))
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(mk)
	defer ks.Zero()

	rec, err := crypto.NewLocalKeyRecord(mk, snap.Header.KDFParams, snap.Header.KeyCheck)
	if err != nil {
		return err
	}
	if err := crypto.SaveLocalKey(ctx.GitDir, *remoteName, rec); err != nil {
		return err
	}
	if err := ensureGitHooks(ctx.GitDir); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "Unlocked remote %q; key cached at %s\n", *remoteName, crypto.LocalKeyPath(ctx.GitDir, *remoteName))
	return nil
}

func runLock(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("lock", stderr)
	remoteName := fs.String("remote", "origin", "Git remote name")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, err := resolveRemoteContext(".", *remoteName)
	if err != nil {
		return err
	}

	err = crypto.DeleteLocalKey(ctx.GitDir, *remoteName)
	if errors.Is(err, os.ErrNotExist) {
		_, _ = fmt.Fprintf(stdout, "Remote %q is already locked\n", *remoteName)
		return nil
	}
	if err != nil {
		return err
	}

	_, _ = fmt.Fprintf(stdout, "Locked remote %q (local key wiped)\n", *remoteName)
	return nil
}
