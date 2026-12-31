package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
	"github.com/jonathanhecl/githidecrypt/internal/remote"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
)

// Version is overridden at build time with -ldflags "-X github.com/jonathanhecl/githidecrypt/internal/cli.Version=...".
var Version = "dev"

// BuildDate is overridden at build time with -ldflags "-X github.com/jonathanhecl/githidecrypt/internal/cli.BuildDate=...".
var BuildDate = ""

func versionString() string {
	if BuildDate != "" {
		return fmt.Sprintf("githidecrypt %s (built %s)", Version, BuildDate)
	}
	return fmt.Sprintf("githidecrypt %s", Version)
}

// interactivePasswordReader is an optional test hook overriding TTY passphrase prompts.
var interactivePasswordReader func(prompt string, confirm bool, minLen int) ([]byte, error)

// Run executes the githidecrypt CLI command and returns a process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	cmd := args[0]
	rest := args[1:]

	var err error
	switch cmd {
	case "init":
		err = runInit(rest, stdout, stderr)
	case "clone":
		err = runClone(rest, stdout, stderr)
	case "keygen":
		err = runKeygen(rest, stdout, stderr)
	case "unlock":
		err = runUnlock(rest, stdout, stderr)
	case "lock":
		err = runLock(rest, stdout, stderr)
	case "rekey":
		err = runRekey(rest, stdout, stderr)
	case "recovery-key":
		err = runRecoveryKey(rest, stdout, stderr)
	case "status":
		err = runStatus(rest, stdout, stderr)
	case "commit":
		err = runCommit(rest, stdout, stderr)
	case "verify":
		err = runVerify(rest, stdout, stderr)
	case "mount":
		err = runMount(rest, stdout, stderr)
	case "umount", "unmount":
		err = runUmount(rest, stdout, stderr)
	case "internal-ref-guard":
		err = runInternalRefGuard(os.Stdin, stdout, stderr)
	case "internal-push-guard":
		err = runInternalPushGuard(rest, stderr)
	case "version", "-v", "--version":
		_, _ = fmt.Fprintln(stdout, versionString())
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "githidecrypt: unknown command %q\n\n", cmd)
		printUsage(stderr)
		return 2
	}

	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `githidecrypt - client-side encrypted Git repositories

Usage:
  githidecrypt <command> [options]

Repository commands:
  init          Initialize encryption for a local Git repository and remote
  clone         Clone an encrypted remote repository
  status        Show encryption and key status for a configured remote
  commit        Configure remote shadow commit message and timestamp mode
  verify        Verify remote vault integrity (--full checks all objects)
  rekey         Rotate the vault master key and re-encrypt all objects & refs

Key management commands:
  keygen        Generate a 32-byte random binary key file
  unlock        Derive and cache the remote master key locally in .git/
  lock          Wipe and remove the cached local key for a remote
  recovery-key  Create or revoke an exportable emergency recovery key

Optional FUSE workspace (Linux):
  mount     Mount an encrypted directory as a plaintext FUSE workspace
  umount    Unmount a FUSE workspace

Other:
  version   Print version information
  help      Show this help message

Run 'githidecrypt <command> --help' for command-specific flags.
`)
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		msg := err.Error()
		if strings.Contains(msg, "invalid boolean value") && (strings.Contains(msg, "for -password") || strings.Contains(msg, "for -new-password")) {
			return fmt.Errorf("%w: --password and --new-password take no value on the command line (passphrases are prompted interactively at runtime so they are never recorded in shell history; use --password alone or --password-file <path>)", err)
		}
		return err
	}
	return nil
}

func unexpectedArgsError(askPassword bool, usage string) error {
	if askPassword {
		return fmt.Errorf("--password takes no command-line value (passphrases are prompted interactively at runtime so they are never recorded in shell history); %s", usage)
	}
	return fmt.Errorf("%s", usage)
}

type remoteContext struct {
	GitDir      string
	RawURL      string
	CleanURL    string
	VaultBranch string
}

func resolveRemoteContext(dir, remoteName string) (*remoteContext, error) {
	gitDir, err := gitexec.GitDir(dir)
	if err != nil {
		return nil, fmt.Errorf("not inside a git repository: %w", err)
	}
	rawURL, err := gitexec.RemoteGetURL(gitDir, remoteName)
	if err != nil {
		return nil, fmt.Errorf("remote %q is not configured (run 'githidecrypt init' first)", remoteName)
	}
	cleanURL := remote.NormalizeRemoteURL(rawURL)
	branch := vault.DefaultVaultBranch
	if b, err := gitexec.ConfigGet(gitDir, "githidecrypt."+remoteName+".branch"); err == nil && b != "" {
		branch = b
	}
	return &remoteContext{
		GitDir:      gitDir,
		RawURL:      rawURL,
		CleanURL:    cleanURL,
		VaultBranch: branch,
	}, nil
}

func readSecretForCommand(passwordFile, keyFile string, askPassword, confirm bool, prompt string) ([]byte, error) {
	minLen := 0
	if confirm {
		minLen = crypto.MinInteractivePasswordLen
	}
	return crypto.ReadSecret(crypto.KeySource{
		PasswordFile:     passwordFile,
		KeyFile:          keyFile,
		AskPassword:      askPassword,
		Interactive:      true,
		Confirm:          confirm,
		MinLen:           minLen,
		ValidateStrength: confirm,
		Prompt:           prompt,
		ReadPasswordFunc: interactivePasswordReader,
	})
}

func deriveAndVerifyKeySet(secret []byte, hdr *vault.Header) ([]byte, *crypto.KeySet, error) {
	mk, err := crypto.DeriveMasterKey(secret, hdr.KDFParams)
	if err != nil {
		return nil, nil, err
	}
	ks, err := crypto.DeriveKeySet(mk, hdr.KDFParams.Salt)
	if err != nil {
		crypto.ZeroBytes(mk)
		return nil, nil, err
	}
	if err := hdr.VerifyKey(ks); err != nil {
		ks.Zero()
		crypto.ZeroBytes(mk)
		return nil, nil, err
	}
	return mk, ks, nil
}

func validateSecretFlags(passwordFile, keyFile, recoveryKeyFile string, askPassword bool) error {
	if askPassword && passwordFile != "" {
		return crypto.ErrConflictingKeySources
	}
	if recoveryKeyFile != "" && (passwordFile != "" || keyFile != "" || askPassword) {
		return fmt.Errorf("flag --recovery-key-file is mutually exclusive with --password, --password-file, and --key-file")
	}
	return nil
}

func unlockKeySetFromHeader(hdr *vault.Header, passwordFile, keyFile, recoveryKeyFile string, askPassword bool, prompt string) ([]byte, *crypto.KeySet, error) {
	if recoveryKeyFile != "" {
		rk, err := crypto.ReadRecoveryKey(recoveryKeyFile)
		if err != nil {
			return nil, nil, err
		}
		defer crypto.ZeroBytes(rk)
		mk, err := hdr.RecoverMasterKey(rk)
		if err != nil {
			return nil, nil, err
		}
		ks, err := crypto.DeriveKeySet(mk, hdr.KDFParams.Salt)
		if err != nil {
			crypto.ZeroBytes(mk)
			return nil, nil, err
		}
		return mk, ks, nil
	}
	secret, err := readSecretForCommand(passwordFile, keyFile, askPassword, false, prompt)
	if err != nil {
		return nil, nil, err
	}
	defer crypto.ZeroBytes(secret)
	return deriveAndVerifyKeySet(secret, hdr)
}

func newProgressPrinter(w io.Writer, label string) vault.ProgressFunc {
	return func(done, total int) {
		if total <= 0 {
			return
		}
		step := total / 10
		if step < 1 {
			step = 1
		}
		if done == 1 || done == total || done%step == 0 {
			pct := (done * 100) / total
			_, _ = fmt.Fprintf(w, "%s: %d/%d (%d%%)\n", label, done, total, pct)
		}
	}
}

func pathWithExeDir() string {
	pathEnv := os.Getenv("PATH")
	exe, err := os.Executable()
	if err != nil {
		return pathEnv
	}
	exeDir := filepath.Dir(exe)
	if exeDir == "" {
		return pathEnv
	}
	for _, entry := range filepath.SplitList(pathEnv) {
		if entry == exeDir {
			return pathEnv
		}
	}
	if pathEnv == "" {
		return "PATH=" + exeDir
	}
	return "PATH=" + pathEnv + string(os.PathListSeparator) + exeDir
}

const helperVCSName = "githidecrypt"

// configureEncryptedRemote stores the clean remote URL and selects the
// git-remote-githidecrypt helper via remote.<name>.vcs. Keeping the URL clean
// lets Git GUIs (including OpenChamber) parse the remote like a normal one.
func configureEncryptedRemote(gitDir, remoteName, cleanURL string) error {
	cleanURL = strings.TrimSpace(cleanURL)
	if err := gitexec.RemoteSetURL(gitDir, remoteName, cleanURL); err != nil {
		return err
	}
	if err := gitexec.ConfigSet(gitDir, "remote."+remoteName+".vcs", helperVCSName); err != nil {
		return err
	}
	return ensureGitHooks(gitDir)
}
