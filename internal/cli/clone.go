package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
	"github.com/jonathanhecl/githidecrypt/internal/remote"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
)

func runClone(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("clone", stderr)
	branch := fs.String("branch", vault.DefaultVaultBranch, "Opaque remote vault branch name")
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
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return unexpectedArgsError(*askPassword && fs.NArg() > 2, "usage: githidecrypt clone [options] <remote-url> [directory]")
	}

	cleanURL := remote.NormalizeRemoteURL(fs.Arg(0))
	if cleanURL == "" {
		return fmt.Errorf("remote URL must not be empty")
	}

	targetDir := ""
	if fs.NArg() == 2 {
		targetDir = fs.Arg(1)
	} else {
		targetDir = defaultCloneDir(cleanURL)
	}

	if entries, err := os.ReadDir(targetDir); err == nil && len(entries) > 0 {
		return fmt.Errorf("destination path %q already exists and is not an empty directory", targetDir)
	}

	tempShadow, err := os.MkdirTemp("", "githidecrypt-clone-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tempShadow)

	probeStore := &vault.Store{
		RemoteURL:   cleanURL,
		VaultBranch: *branch,
		ShadowDir:   filepath.Join(tempShadow, "shadow.git"),
	}
	snap, err := probeStore.Sync()
	if err != nil {
		return fmt.Errorf("sync remote vault: %w", err)
	}
	if snap.Empty {
		return fmt.Errorf("remote %s does not contain an initialized githidecrypt vault", cleanURL)
	}

	mk, ks, err := unlockKeySetFromHeader(snap.Header, *passwordFile, *keyFile, *recoveryKeyFile, *askPassword, fmt.Sprintf("Enter githidecrypt passphrase for %s: ", cleanURL))
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(mk)
	defer ks.Zero()

	state, err := probeStore.LoadState(snap, ks)
	if err != nil {
		return err
	}

	initBranch := "main"
	if strings.HasPrefix(state.Head, "refs/heads/") {
		initBranch = strings.TrimPrefix(state.Head, "refs/heads/")
	}

	if err := gitexec.InitRepo(targetDir, state.ObjectFormat, initBranch, false); err != nil {
		return err
	}
	targetGitDir, err := gitexec.GitDir(targetDir)
	if err != nil {
		return err
	}

	transportURL := formatHelperTransportURL(cleanURL)
	if err := gitexec.RemoteSetURL(targetGitDir, "origin", transportURL); err != nil {
		return err
	}
	if err := gitexec.ConfigSet(targetGitDir, "githidecrypt.origin.branch", *branch); err != nil {
		return err
	}

	rec, err := crypto.NewLocalKeyRecord(mk, snap.Header.KDFParams, snap.Header.KeyCheck)
	if err != nil {
		return err
	}
	if err := crypto.SaveLocalKey(targetGitDir, "origin", rec); err != nil {
		return err
	}

	fetchCmd := exec.Command("git", "-C", targetDir, "fetch", "origin")
	fetchCmd.Env = gitexec.SanitizedEnv(pathWithExeDir())
	if out, err := fetchCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("fetch cloned vault: %v\n%s", err, string(out))
	}

	if state.Head != "" && state.Refs[state.Head] != "" {
		coCmd := exec.Command("git", "-C", targetDir, "checkout", "-B", initBranch, "--track", "origin/"+initBranch)
		coCmd.Env = gitexec.SanitizedEnv()
		if out, err := coCmd.CombinedOutput(); err != nil {
			return fmt.Errorf("checkout %s: %v\n%s", initBranch, err, string(out))
		}
	}

	_, _ = fmt.Fprintf(stdout, "Cloned encrypted repository into %s (branch: %s, format: %s)\n", targetDir, initBranch, state.ObjectFormat)
	return nil
}

func defaultCloneDir(cleanURL string) string {
	u := strings.TrimSuffix(cleanURL, "/")
	if idx := strings.LastIndexAny(u, "/:"); idx >= 0 && idx+1 < len(u) {
		u = u[idx+1:]
	}
	u = strings.TrimSuffix(u, ".git")
	if u == "" || u == "." || u == ".." {
		return "repo"
	}
	return u
}
