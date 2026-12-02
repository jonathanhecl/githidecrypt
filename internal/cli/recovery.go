package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
)

func runRecoveryKey(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: githidecrypt recovery-key <create|revoke> [options]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "create":
		return runRecoveryKeyCreate(rest, stdout, stderr)
	case "revoke":
		return runRecoveryKeyRevoke(rest, stdout, stderr)
	default:
		return fmt.Errorf("unknown recovery-key subcommand %q (expected create or revoke)", sub)
	}
}

func runRecoveryKeyCreate(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("recovery-key create", stderr)
	remoteName := fs.String("remote", "origin", "Git remote name")
	outPath := fs.String("out", "", "Write recovery key to file (mode 0600) instead of stdout")
	force := fs.Bool("force", false, "Overwrite existing output file")
	passwordFile := fs.String("password-file", "", "Read passphrase from file if local key is locked")
	keyFile := fs.String("key-file", "", "Read 32+ byte binary key from file if local key is locked")
	askPassword := fs.Bool("password", false, "Prompt interactively for passphrase at runtime (can be combined with --key-file)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := validateSecretFlags(*passwordFile, *keyFile, "", *askPassword); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return unexpectedArgsError(*askPassword, "usage: githidecrypt recovery-key create [options]")
	}

	ctx, store, snap, rec, mk, ks, err := loadRemoteMasterAndKeys(*remoteName, *passwordFile, *keyFile, *askPassword)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(mk)
	defer ks.Zero()

	rk, err := crypto.GenerateRecoveryKey()
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(rk)

	formatted, err := crypto.FormatRecoveryKey(rk)
	if err != nil {
		return err
	}

	if !snap.Empty {
		if err := store.UpdateHeader(ks, func(h *vault.Header) error {
			return h.SetRecoverySlot(rk, mk)
		}); err != nil {
			return err
		}
	}

	if rec != nil {
		wrapped, err := crypto.WrapMasterKey(rk, mk, rec.KDFParams.Salt)
		if err != nil {
			return err
		}
		rec.RecoverySlotData = wrapped
		if err := crypto.SaveLocalKey(ctx.GitDir, *remoteName, rec); err != nil {
			return err
		}
	}

	if *outPath != "" {
		if err := crypto.WriteRecoveryKeyFile(*outPath, formatted, *force); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "Recovery key created for remote %q and written to %s (mode 0600)\n", *remoteName, *outPath)
	} else {
		_, _ = fmt.Fprintf(stdout, "Recovery key for remote %q:\n%s\n\nStore this key offline in a secure location. Anyone with it can recover the vault.\n", *remoteName, formatted)
	}
	return nil
}

func runRecoveryKeyRevoke(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("recovery-key revoke", stderr)
	remoteName := fs.String("remote", "origin", "Git remote name")
	passwordFile := fs.String("password-file", "", "Read passphrase from file if local key is locked")
	keyFile := fs.String("key-file", "", "Read 32+ byte binary key from file if local key is locked")
	askPassword := fs.Bool("password", false, "Prompt interactively for passphrase at runtime (can be combined with --key-file)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := validateSecretFlags(*passwordFile, *keyFile, "", *askPassword); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return unexpectedArgsError(*askPassword, "usage: githidecrypt recovery-key revoke [options]")
	}

	ctx, store, snap, rec, mk, ks, err := loadRemoteMasterAndKeys(*remoteName, *passwordFile, *keyFile, *askPassword)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(mk)
	defer ks.Zero()

	if !snap.Empty {
		if err := store.UpdateHeader(ks, func(h *vault.Header) error {
			h.ClearRecoverySlot()
			return nil
		}); err != nil {
			return err
		}
	}

	if rec != nil && rec.RecoverySlotData != "" {
		rec.RecoverySlotData = ""
		if err := crypto.SaveLocalKey(ctx.GitDir, *remoteName, rec); err != nil {
			return err
		}
	}

	_, _ = fmt.Fprintf(stdout, "Revoked recovery key for remote %q\n", *remoteName)
	return nil
}

func loadRemoteMasterAndKeys(remoteName, passwordFile, keyFile string, askPassword bool) (*remoteContext, *vault.Store, *vault.RemoteSnapshot, *crypto.LocalKeyRecord, []byte, *crypto.KeySet, error) {
	ctx, err := resolveRemoteContext(".", remoteName)
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	store := vault.NewStore(ctx.GitDir, ctx.CleanURL, ctx.VaultBranch)
	meta := gitexec.LoadCommitMeta(ctx.GitDir, remoteName)
	store.CommitMeta = &meta
	snap, err := store.Sync()
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}

	if passwordFile == "" && keyFile == "" && !askPassword {
		rec, loadErr := crypto.LoadLocalKey(ctx.GitDir, remoteName)
		if loadErr == nil {
			mk, err := rec.MasterKeyBytes()
			if err != nil {
				return nil, nil, nil, nil, nil, nil, err
			}
			ks, err := crypto.DeriveKeySet(mk, rec.KDFParams.Salt)
			if err != nil {
				crypto.ZeroBytes(mk)
				return nil, nil, nil, nil, nil, nil, err
			}
			if !snap.Empty {
				if err := snap.Header.VerifyKey(ks); err != nil {
					ks.Zero()
					crypto.ZeroBytes(mk)
					return nil, nil, nil, nil, nil, nil, err
				}
			}
			return ctx, store, snap, rec, mk, ks, nil
		} else if !errors.Is(loadErr, os.ErrNotExist) {
			return nil, nil, nil, nil, nil, nil, loadErr
		}
	}

	if snap.Empty {
		return nil, nil, nil, nil, nil, nil, fmt.Errorf("remote %q is locked and has no vault yet (run 'githidecrypt init' first)", remoteName)
	}
	mk, ks, err := unlockKeySetFromHeader(snap.Header, passwordFile, keyFile, "", askPassword, fmt.Sprintf("Enter githidecrypt passphrase for %s: ", remoteName))
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	return ctx, store, snap, nil, mk, ks, nil
}
