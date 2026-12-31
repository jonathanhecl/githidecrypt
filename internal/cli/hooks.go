package cli

import (
	"bufio"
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

const (
	refGuardHookMarker  = "# githidecrypt ref guard v1"
	pushGuardHookMarker = "# githidecrypt push guard v1"
)

// ensureGitHooks installs the githidecrypt reference-transaction and pre-push
// guards into gitDir. Existing user hooks that are not managed by githidecrypt
// are left untouched.
func ensureGitHooks(gitDir string) error {
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return fmt.Errorf("create hooks directory: %w", err)
	}
	if err := writeManagedHook(filepath.Join(hooksDir, "reference-transaction"), refGuardHookScript(), refGuardHookMarker); err != nil {
		return err
	}
	return writeManagedHook(filepath.Join(hooksDir, "pre-push"), pushGuardHookScript(), pushGuardHookMarker)
}

func writeManagedHook(path, content, marker string) error {
	if existing, err := os.ReadFile(path); err == nil {
		if !strings.Contains(string(existing), marker) {
			// Preserve any hook installed by the user or another tool.
			return nil
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp := path + ".githidecrypt.tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o755); err != nil {
		return fmt.Errorf("write hook %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("install hook %s: %w", path, err)
	}
	return nil
}

func hookBinaryCommand() string {
	exe, err := os.Executable()
	if err == nil {
		base := filepath.Base(exe)
		if base == "githidecrypt" || strings.HasPrefix(base, "githidecrypt-") {
			return shellQuote(exe)
		}
	}
	return "githidecrypt"
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func refGuardHookScript() string {
	return `#!/bin/sh
` + refGuardHookMarker + `
[ "$1" = "committed" ] || exit 0
[ -n "$GITHIDECRYPT_SKIP_REF_GUARD" ] && exit 0
input=$(cat)
case "$input" in
  *" refs/remotes/"*|*" refs/openchamber/"*|*" refs/pull/"*|*" refs/tags/"*) ;;
  *) exit 0 ;;
esac
printf '%s\n' "$input" | ` + hookBinaryCommand() + ` internal-ref-guard || true
exit 0
`
}

func pushGuardHookScript() string {
	return `#!/bin/sh
` + pushGuardHookMarker + `
[ -n "$GITHIDECRYPT_SKIP_PUSH_GUARD" ] && exit 0
exec ` + hookBinaryCommand() + ` internal-push-guard "$1" "$2"
`
}

func hookGitDir() (string, error) {
	if envDir := strings.TrimSpace(os.Getenv("GIT_DIR")); envDir != "" {
		abs, err := filepath.Abs(envDir)
		if err != nil {
			return "", err
		}
		return abs, nil
	}
	return gitexec.GitDir(".")
}

func isZeroOID(oid string) bool {
	oid = strings.TrimSpace(oid)
	if oid == "" {
		return true
	}
	for _, r := range oid {
		if r != '0' {
			return false
		}
	}
	return true
}

// runInternalRefGuard repairs remote-tracking (or temporary) refs that a Git
// client updated directly to an encrypted vault commit, e.g. when a GUI ran
// `git fetch <raw-url>` and bypassed remote.<name>.vcs. It fetches the same
// branch through git-remote-githidecrypt so the local ref points to plaintext
// commits instead of the opaque vault snapshot.
func runInternalRefGuard(stdin io.Reader, stdout, stderr io.Writer) error {
	gitDir, err := hookGitDir()
	if err != nil {
		return err
	}
	scanner := bufio.NewScanner(stdin)
	for scanner.Scan() {
		fields := strings.Fields(strings.TrimSpace(scanner.Text()))
		if len(fields) != 3 {
			continue
		}
		oldOID, newOID, ref := fields[0], fields[1], fields[2]
		if isZeroOID(newOID) || ref == "HEAD" || strings.HasPrefix(ref, "refs/heads/") {
			continue
		}
		if !isVaultCommit(gitDir, newOID) {
			continue
		}
		if err := repairVaultRef(gitDir, ref, oldOID, newOID); err != nil {
			_, _ = fmt.Fprintf(stderr, "githidecrypt: warning: ref %s was fetched directly from an encrypted vault and could not be repaired automatically: %v\n", ref, err)
		}
	}
	return scanner.Err()
}

func isVaultCommit(gitDir, oid string) bool {
	paths, err := gitexec.LsTreeRecursive(gitDir, oid)
	if err != nil {
		return false
	}
	return paths[vault.HeaderFile] != "" && paths[vault.RefsFile] != ""
}

func appendUnique(list []string, value string) []string {
	if value == "" {
		return list
	}
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

func decryptVaultRefsFromCommit(gitDir, commitOID, remoteName string) (*vault.RefState, error) {
	paths, err := gitexec.LsTreeRecursive(gitDir, commitOID)
	if err != nil {
		return nil, err
	}
	headerOID := paths[vault.HeaderFile]
	refsOID := paths[vault.RefsFile]
	if headerOID == "" || refsOID == "" {
		return nil, fmt.Errorf("commit %s is not a githidecrypt vault snapshot", commitOID)
	}

	blobs := make(map[string][]byte, 2)
	if err := gitexec.CatFileBatch(gitDir, []string{headerOID, refsOID}, func(obj gitexec.RawObject) error {
		blobs[obj.OID] = obj.Content
		return nil
	}); err != nil {
		return nil, err
	}
	hdr, err := vault.ParseHeader(blobs[headerOID])
	if err != nil {
		return nil, err
	}
	rec, err := crypto.LoadLocalKey(gitDir, remoteName)
	if err != nil {
		return nil, err
	}
	ks, err := rec.DeriveLocalKeySet()
	if err != nil {
		return nil, err
	}
	defer ks.Zero()
	if err := hdr.VerifyKey(ks); err != nil {
		return nil, err
	}
	return vault.DecryptRefs(ks, blobs[refsOID])
}

func repairVaultRef(gitDir, ref, oldOID, newOID string) error {
	candidates := make([]string, 0, 4)
	refRemote, refBranch := "", ""
	if strings.HasPrefix(ref, "refs/remotes/") {
		rest := strings.TrimPrefix(ref, "refs/remotes/")
		if idx := strings.IndexByte(rest, '/'); idx > 0 {
			refRemote = rest[:idx]
			refBranch = rest[idx+1:]
		}
	}
	candidates = appendUnique(candidates, refRemote)
	if remoteURLs, err := gitexec.RemoteURLs(gitDir); err == nil {
		for name := range remoteURLs {
			if vcs, vcsErr := gitexec.ConfigGet(gitDir, "remote."+name+".vcs"); vcsErr == nil && vcs == helperVCSName {
				candidates = appendUnique(candidates, name)
			}
		}
	}
	if vcs, err := gitexec.ConfigGet(gitDir, "remote.origin.vcs"); err == nil && vcs == helperVCSName {
		candidates = appendUnique(candidates, "origin")
	}

	var lastErr error
	for _, remoteName := range candidates {
		state, err := decryptVaultRefsFromCommit(gitDir, newOID, remoteName)
		if err != nil {
			lastErr = err
			continue
		}
		branch := ""
		if refRemote == remoteName {
			branch = refBranch
		}
		if branch == "" || branch == "HEAD" {
			branch = strings.TrimPrefix(state.Head, "refs/heads/")
		}
		if branch == "" {
			for name := range state.Refs {
				if strings.HasPrefix(name, "refs/heads/") {
					branch = strings.TrimPrefix(name, "refs/heads/")
					break
				}
			}
		}
		if branch == "" {
			lastErr = fmt.Errorf("vault has no branch matching %s", ref)
			continue
		}
		if err := nestedHelperFetch(gitDir, remoteName, branch, ref); err != nil {
			lastErr = err
			continue
		}
		return nil
	}

	if rollbackErr := rollbackRef(gitDir, ref, oldOID, newOID); rollbackErr != nil {
		if lastErr == nil {
			return rollbackErr
		}
		return fmt.Errorf("%v (rollback failed: %v)", lastErr, rollbackErr)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no configured githidecrypt remote could decrypt %s", newOID)
	}
	return lastErr
}

func nestedHelperFetch(gitDir, remoteName, branch, dstRef string) error {
	args := []string{
		"fetch", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head",
		remoteName,
		"+refs/heads/" + branch + ":" + dstRef,
	}
	cmd := exec.Command("git", args...)
	cmd.Env = gitexec.SanitizedEnv(
		"GIT_DIR="+gitDir,
		"GITHIDECRYPT_SKIP_REF_GUARD=1",
		pathWithExeDir(),
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func rollbackRef(gitDir, ref, oldOID, newOID string) error {
	args := []string{"update-ref", ref, oldOID, newOID}
	if isZeroOID(oldOID) {
		args = []string{"update-ref", "-d", ref, newOID}
	}
	cmd := exec.Command("git", args...)
	cmd.Env = gitexec.SanitizedEnv(
		"GIT_DIR="+gitDir,
		"GITHIDECRYPT_SKIP_REF_GUARD=1",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// runInternalPushGuard blocks pushes that bypass git-remote-githidecrypt by
// pushing straight to a githidecrypt remote URL. Such a push would publish
// plaintext Git objects (or corrupt the opaque vault branch) on the remote.
func runInternalPushGuard(args []string, stderr io.Writer) error {
	gitDir, err := hookGitDir()
	if err != nil {
		return err
	}
	remoteName, remoteURL := "", ""
	if len(args) > 0 {
		remoteName = args[0]
	}
	if len(args) > 1 {
		remoteURL = args[1]
	}

	if hasHelperPrefix(remoteName) || hasHelperPrefix(remoteURL) {
		return nil
	}
	if remoteName != "" {
		if vcs, err := gitexec.ConfigGet(gitDir, "remote."+remoteName+".vcs"); err == nil && vcs == helperVCSName {
			return nil
		}
	}

	normURL := remote.NormalizeRemoteURL(remoteURL)
	if normURL == "" {
		normURL = remote.NormalizeRemoteURL(remoteName)
	}
	remoteURLs, err := gitexec.RemoteURLs(gitDir)
	if err != nil {
		return nil
	}
	for name, rawURL := range remoteURLs {
		vcs, vcsErr := gitexec.ConfigGet(gitDir, "remote."+name+".vcs")
		if vcsErr != nil || vcs != helperVCSName {
			continue
		}
		if remote.NormalizeRemoteURL(rawURL) == normURL {
			return fmt.Errorf("refusing direct push to encrypted remote %q via raw URL; push using the configured remote name instead (e.g. 'git push %s ...') so git-remote-githidecrypt encrypts objects", rawURL, name)
		}
	}
	return nil
}

func hasHelperPrefix(u string) bool {
	u = strings.TrimSpace(u)
	return strings.HasPrefix(u, helperVCSName+"::") || strings.HasPrefix(u, helperVCSName+"://")
}
