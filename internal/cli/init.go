package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
	"github.com/jonathanhecl/githidecrypt/internal/remote"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
)

func runInit(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("init", stderr)
	remoteName := fs.String("remote", "origin", "Git remote name to configure")
	branch := fs.String("branch", vault.DefaultVaultBranch, "Opaque remote vault branch name")
	objectFormat := fs.String("object-format", "", "Git object hash algorithm for a new local repository (sha1 or sha256; auto-detected from remote if omitted)")
	passwordFile := fs.String("password-file", "", "Read passphrase from file")
	keyFile := fs.String("key-file", "", "Read 32+ byte binary key from file")
	askPassword := fs.Bool("password", false, "Prompt interactively for passphrase at runtime (can be combined with --key-file)")
	force := fs.Bool("force", false, "Overwrite an existing remote vault (or non-vault branch) with a fresh encrypted vault")
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	objFmt, err := gitexec.NormalizeObjectFormat(*objectFormat)
	if err != nil {
		return err
	}
	if err := validateSecretFlags(*passwordFile, *keyFile, "", *askPassword); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return unexpectedArgsError(*askPassword, "usage: githidecrypt init [options] [remote-url]")
	}

	var cleanURL string
	gitDir, err := gitexec.GitDir(".")
	if err == nil {
		existingFmt, fmtErr := gitexec.ObjectFormat(gitDir)
		if objFmt != "" && fmtErr == nil && existingFmt != "" && objFmt != existingFmt {
			return fmt.Errorf("existing local Git repository uses object format %q, which does not match --object-format=%s", existingFmt, objFmt)
		}
		if fs.NArg() >= 1 {
			cleanURL = remote.NormalizeRemoteURL(fs.Arg(0))
		} else {
			existingURL, err := gitexec.RemoteGetURL(gitDir, *remoteName)
			if err != nil {
				return fmt.Errorf("no remote URL given and remote %q is not configured", *remoteName)
			}
			cleanURL = remote.NormalizeRemoteURL(existingURL)
		}
		if cleanURL == "" {
			return fmt.Errorf("remote URL must not be empty")
		}
	} else {
		if fs.NArg() < 1 {
			return fmt.Errorf("no remote URL given and current directory is not a git repository")
		}
		cleanURL = remote.NormalizeRemoteURL(fs.Arg(0))
		if cleanURL == "" {
			return fmt.Errorf("remote URL must not be empty")
		}
		if objFmt == "" {
			if detected, detErr := gitexec.RemoteObjectFormat(cleanURL); detErr == nil && detected != "" {
				objFmt = detected
			}
		}
		if initErr := gitexec.InitRepo(".", objFmt, "main", false); initErr != nil {
			return fmt.Errorf("initialize git repository: %w", initErr)
		}
		gitDir, err = gitexec.GitDir(".")
		if err != nil {
			return err
		}
	}

	if err := configureEncryptedRemote(gitDir, *remoteName, cleanURL); err != nil {
		return err
	}
	if err := gitexec.ConfigSet(gitDir, "githidecrypt."+*remoteName+".branch", *branch); err != nil {
		return err
	}

	store := vault.NewStore(gitDir, cleanURL, *branch)
	meta := gitexec.LoadCommitMeta(gitDir, *remoteName)
	store.CommitMeta = &meta
	snap, err := store.Sync()
	needsReset := false
	if errors.Is(err, vault.ErrNotVault) {
		if !*force {
			return fmt.Errorf("remote %s branch %q already contains non-vault commits (pass --force to overwrite it with a new githidecrypt vault)", cleanURL, *branch)
		}
		needsReset = true
		err = nil
	}
	if err != nil {
		return fmt.Errorf("check remote vault: %w", err)
	}
	if !needsReset && !snap.Empty {
		if !*force {
			// Refreshing an already-initialized local repo (remote configuration,
			// hooks, etc.) is safe and needs no passphrase when the cached key
			// already unlocks the remote vault.
			if fs.NArg() == 0 {
				if rec, loadErr := crypto.LoadLocalKey(gitDir, *remoteName); loadErr == nil {
					if ks, deriveErr := rec.DeriveLocalKeySet(); deriveErr == nil {
						verifyErr := snap.Header.VerifyKey(ks)
						ks.Zero()
						if verifyErr == nil {
							_, _ = fmt.Fprintf(stdout, "githidecrypt is already initialized for remote %q; local configuration and hooks refreshed\n", *remoteName)
							return nil
						}
					}
				}
			}
			return fmt.Errorf("remote %s already contains a githidecrypt vault (use 'githidecrypt unlock' or 'githidecrypt clone', or pass --force to overwrite the remote vault)", cleanURL)
		}
		needsReset = true
	}

	secret, err := readSecretForCommand(*passwordFile, *keyFile, *askPassword, true, "Enter new githidecrypt passphrase (min 12 chars; must be strong): ")
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(secret)

	params, err := crypto.DefaultArgon2Params()
	if err != nil {
		return err
	}
	mk, err := crypto.DeriveMasterKey(secret, params)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(mk)

	ks, err := crypto.DeriveKeySet(mk, params.Salt)
	if err != nil {
		return err
	}
	defer ks.Zero()

	hdr, err := vault.NewHeader(ks, params)
	if err != nil {
		return err
	}
	rec, err := crypto.NewLocalKeyRecord(mk, params, hdr.KeyCheck)
	if err != nil {
		return err
	}

	localFmt, fmtErr := gitexec.ObjectFormat(gitDir)
	if fmtErr != nil || localFmt == "" {
		localFmt = "sha1"
	}

	if needsReset {
		if err := store.ResetVault(ks, params, localFmt); err != nil {
			return fmt.Errorf("overwrite remote vault: %w", err)
		}
	}
	if err := crypto.SaveLocalKey(gitDir, *remoteName, rec); err != nil {
		return err
	}

	if needsReset {
		_, _ = fmt.Fprintf(stdout, "Overwrote remote vault branch %q with a fresh encrypted vault (old remote history orphaned)\n", *branch)
	}
	_, _ = fmt.Fprintf(stdout, "Initialized githidecrypt for remote %q (%s, format: %s)\n", *remoteName, cleanURL, localFmt)
	_, _ = fmt.Fprintf(stdout, "Local key cached at %s\n", crypto.LocalKeyPath(gitDir, *remoteName))
	_, _ = fmt.Fprintf(stdout, "Use normal Git commands: git add . && git commit -m \"...\" && git push -u %s main\n", *remoteName)
	return nil
}
