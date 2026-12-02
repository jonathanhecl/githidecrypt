package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
)

func runRekey(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("rekey", stderr)
	remoteName := fs.String("remote", "origin", "Git remote name")
	passwordFile := fs.String("password-file", "", "Read current passphrase from file")
	keyFile := fs.String("key-file", "", "Read current 32+ byte binary key from file")
	recoveryKeyFile := fs.String("recovery-key-file", "", "Read current recovery key (GHC1-...) from file")
	newPasswordFile := fs.String("new-password-file", "", "Read new passphrase from file")
	newKeyFile := fs.String("new-key-file", "", "Read new 32+ byte binary key from file")
	purgeHistory := fs.Bool("purge-history", false, "Force-push a single orphan commit so old encrypted vault history is orphaned")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if err := validateSecretFlags(*passwordFile, *keyFile, *recoveryKeyFile); err != nil {
		return err
	}
	if *newPasswordFile != "" && *newKeyFile != "" {
		return fmt.Errorf("flags --new-password-file and --new-key-file are mutually exclusive")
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

	var oldKS *crypto.KeySet
	hasExplicitOld := *passwordFile != "" || *keyFile != "" || *recoveryKeyFile != ""
	if !snap.Empty {
		if !hasExplicitOld {
			if rec, loadErr := crypto.LoadLocalKey(ctx.GitDir, *remoteName); loadErr == nil {
				oldKS, err = rec.DeriveLocalKeySet()
				if err != nil {
					return err
				}
				if err := snap.Header.VerifyKey(oldKS); err != nil {
					oldKS.Zero()
					return err
				}
			} else if !errors.Is(loadErr, os.ErrNotExist) {
				return loadErr
			}
		}
		if oldKS == nil {
			var oldMK []byte
			oldMK, oldKS, err = unlockKeySetFromHeader(
				snap.Header,
				*passwordFile,
				*keyFile,
				*recoveryKeyFile,
				fmt.Sprintf("Enter CURRENT githidecrypt passphrase for %s: ", *remoteName),
			)
			if err != nil {
				return err
			}
			crypto.ZeroBytes(oldMK)
		}
		defer oldKS.Zero()
	} else if *recoveryKeyFile != "" {
		return fmt.Errorf("remote %q vault is empty; cannot unlock with --recovery-key-file", *remoteName)
	}

	newSecret, err := crypto.ReadSecret(crypto.KeySource{
		PasswordFile: *newPasswordFile,
		KeyFile:      *newKeyFile,
		Interactive:  true,
		Confirm:      true,
		MinLen:       crypto.MinInteractivePasswordLen,
		NoEnv:        true,
		Prompt:       "Enter NEW githidecrypt passphrase (min 12 chars): ",
	})
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(newSecret)

	newParams, err := crypto.DefaultArgon2Params()
	if err != nil {
		return err
	}
	newMK, err := crypto.DeriveMasterKey(newSecret, newParams)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(newMK)

	newKS, err := crypto.DeriveKeySet(newMK, newParams.Salt)
	if err != nil {
		return err
	}
	defer newKS.Zero()

	newHdr, err := vault.NewHeader(newKS, newParams)
	if err != nil {
		return err
	}
	newRec, err := crypto.NewLocalKeyRecord(newMK, newParams, newHdr.KeyCheck)
	if err != nil {
		return err
	}

	if snap.Empty {
		if err := crypto.SaveLocalKey(ctx.GitDir, *remoteName, newRec); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stdout, "Rotated local key for empty remote %q (0 remote objects)\n", *remoteName)
		return nil
	}

	rep, err := store.Rekey(oldKS, newKS, newParams, vault.RekeyOptions{
		PurgeHistory: *purgeHistory,
		Progress:     newProgressPrinter(stdout, "Re-encrypting objects"),
	})
	if err != nil {
		return err
	}

	if err := crypto.SaveLocalKey(ctx.GitDir, *remoteName, newRec); err != nil {
		return fmt.Errorf("remote vault rotated, but saving local key failed: %w", err)
	}

	_, _ = fmt.Fprintf(stdout, "Rekey complete for remote %q (%d objects, %d refs)\n", *remoteName, rep.ObjectCount, rep.RefCount)
	if rep.PurgedHistory {
		_, _ = fmt.Fprintln(stdout, "Vault history purged via force-push (run 'git gc --prune=now' on bare remotes if desired)")
	}
	if rep.HadRecoverySlot {
		_, _ = fmt.Fprintln(stdout, "Note: previous recovery key was invalidated; run 'githidecrypt recovery-key create' to issue a new one")
	}
	_, _ = fmt.Fprintln(stdout, "Other machines must run 'githidecrypt unlock' with the new secret before their next push/pull")
	return nil
}
