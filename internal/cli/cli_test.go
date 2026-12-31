package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
)

func TestCLIUnitFlagsAndHelp(t *testing.T) {
	t.Run("help-and-version", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := Run([]string{"--help"}, &out, &errBuf); code != 0 {
			t.Fatalf("help exit code = %d, stderr=%s", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "githidecrypt - client-side encrypted Git repositories") {
			t.Fatalf("unexpected help output: %s", out.String())
		}

		out.Reset()
		if code := Run([]string{"version"}, &out, &errBuf); code != 0 {
			t.Fatalf("version exit code = %d", code)
		}
		if !strings.Contains(out.String(), "githidecrypt ") {
			t.Fatalf("unexpected version output: %s", out.String())
		}

		prevVer, prevDate := Version, BuildDate
		t.Cleanup(func() {
			Version = prevVer
			BuildDate = prevDate
		})
		Version = "2026.12.02-010000+abc1234"
		BuildDate = "2026-12-02T01:00:00-0300"
		out.Reset()
		if code := Run([]string{"--version"}, &out, &errBuf); code != 0 {
			t.Fatalf("--version exit code = %d", code)
		}
		want := "githidecrypt 2026.12.02-010000+abc1234 (built 2026-12-02T01:00:00-0300)\n"
		if out.String() != want {
			t.Fatalf("--version = %q, want %q", out.String(), want)
		}
	})

	t.Run("unknown-command", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := Run([]string{"nope"}, &out, &errBuf); code != 2 {
			t.Fatalf("unknown command exit code = %d, want 2", code)
		}
	})

	t.Run("mutually-exclusive-key-flags", func(t *testing.T) {
		for _, sub := range [][]string{
			{"init", "--password", "--password-file", "p", "/tmp/r"},
			{"clone", "--password", "--password-file", "p", "/tmp/r"},
			{"unlock", "--password", "--password-file", "p"},
			{"unlock", "--password-file", "p", "--recovery-key-file", "r"},
			{"unlock", "--password", "--recovery-key-file", "r"},
			{"unlock", "--key-file", "k", "--recovery-key-file", "r"},
			{"verify", "--password", "--password-file", "p"},
			{"verify", "--key-file", "k", "--recovery-key-file", "r"},
			{"rekey", "--password", "--password-file", "p"},
			{"rekey", "--new-password", "--new-password-file", "np"},
			{"recovery-key", "create", "--password", "--password-file", "p"},
			{"recovery-key", "revoke", "--password", "--password-file", "p"},
			{"mount", "--password", "--password-file", "p", "/tmp/a", "/tmp/b"},
		} {
			var out, errBuf bytes.Buffer
			if code := Run(sub, &out, &errBuf); code == 0 {
				t.Fatalf("expected %v to fail on conflicting flags", sub)
			}
			if !strings.Contains(errBuf.String(), "mutually exclusive") {
				t.Fatalf("expected mutually exclusive error for %v, got: %s", sub, errBuf.String())
			}
		}
	})

	t.Run("reject-inline-password-value", func(t *testing.T) {
		for _, sub := range [][]string{
			{"init", "--password=mysecret", "/tmp/r"},
			{"unlock", "--password=mysecret"},
			{"rekey", "--new-password=mysecret"},
			{"unlock", "--password", "mysecret"},
			{"init", "--password", "mysecret", "/tmp/r"},
		} {
			var out, errBuf bytes.Buffer
			if code := Run(sub, &out, &errBuf); code == 0 {
				t.Fatalf("expected %v to fail on inline password value", sub)
			}
			if !strings.Contains(errBuf.String(), "shell history") {
				t.Fatalf("expected shell history warning for %v, got: %s", sub, errBuf.String())
			}
		}
	})

	t.Run("invalid-object-format", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := Run([]string{"init", "--object-format", "md5", "/tmp/r"}, &out, &errBuf); code == 0 {
			t.Fatal("expected unsupported --object-format to fail")
		}
		if !strings.Contains(errBuf.String(), "unsupported object format") {
			t.Fatalf("unexpected error output: %s", errBuf.String())
		}
	})

	t.Run("invalid-commit-options", func(t *testing.T) {
		tmp := t.TempDir()
		if err := gitexec.InitRepo(tmp, "sha1", "main", false); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, tmp, "remote", "add", "origin", "githidecrypt::/tmp/r.git")

		for _, sub := range [][]string{
			{"commit", "date", "bogus"},
			{"commit", "text", ""},
			{"commit", "text", "sync", "bogus"},
			{"commit", "unknown"},
		} {
			_, _, code := runCLI(t, tmp, sub...)
			if code == 0 {
				t.Fatalf("expected %v to fail", sub)
			}
		}
	})
}

func TestCLIEndToEndWorkflows(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping CLI end-to-end integration tests in -short mode")
	}

	binDir := t.TempDir()
	helperBin := filepath.Join(binDir, "git-remote-githidecrypt")
	buildCmd := exec.Command("go", "build", "-o", helperBin, "../../cmd/git-remote-githidecrypt")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build git-remote-githidecrypt: %v\n%s", err, string(out))
	}
	cliBin := filepath.Join(binDir, "githidecrypt")
	buildCLICmd := exec.Command("go", "build", "-o", cliBin, "../../cmd/githidecrypt")
	if out, err := buildCLICmd.CombinedOutput(); err != nil {
		t.Fatalf("build githidecrypt: %v\n%s", err, string(out))
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	t.Run("keyfile-keygen-init-push-verify-clone-pull", func(t *testing.T) {
		tmp := t.TempDir()
		keyFile := filepath.Join(tmp, "vault.key")
		bareRemote := filepath.Join(tmp, "remote.git")
		repoA := filepath.Join(tmp, "repoA")
		repoB := filepath.Join(tmp, "repoB")

		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repoA, 0o755); err != nil {
			t.Fatal(err)
		}

		// 1. keygen
		out, errOut, code := runCLI(t, tmp, "keygen", "--out", keyFile)
		if code != 0 {
			t.Fatalf("keygen failed (%d): %s\n%s", code, out, errOut)
		}

		// 2. init --key-file
		out, errOut, code = runCLI(t, repoA, "init", "--key-file", keyFile, bareRemote)
		if code != 0 {
			t.Fatalf("init failed (%d): %s\n%s", code, out, errOut)
		}
		if got := runGitTest(t, repoA, "config", "--get", "remote.origin.url"); got != bareRemote {
			t.Fatalf("remote.origin.url = %q, want clean URL %q", got, bareRemote)
		}
		if got := runGitTest(t, repoA, "config", "--get", "remote.origin.vcs"); got != "githidecrypt" {
			t.Fatalf("remote.origin.vcs = %q, want githidecrypt", got)
		}
		if got := runGitTest(t, repoA, "remote", "get-url", "origin"); got != bareRemote {
			t.Fatalf("git remote get-url origin = %q, want clean URL %q", got, bareRemote)
		}

		// 3. normal git add, commit, push
		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repoA, "notes.md"), []byte("# Top Secret\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", "notes.md")
		runGitTest(t, repoA, "commit", "-m", "Add confidential notes")
		runGitTest(t, repoA, "push", "-u", "origin", "main")

		// 4. verify
		out, errOut, code = runCLI(t, repoA, "verify")
		if code != 0 {
			t.Fatalf("verify failed (%d): %s\n%s", code, out, errOut)
		}
		if !strings.Contains(out, "Vault verified OK") || !strings.Contains(out, "Objects:      3") {
			t.Fatalf("unexpected verify output:\n%s", out)
		}

		// 5. clone --key-file (plus wrong key rejection check)
		wrongKey := filepath.Join(tmp, "wrong.key")
		if _, errOut, code := runCLI(t, tmp, "keygen", "--out", wrongKey); code != 0 {
			t.Fatalf("keygen wrongKey failed: %s", errOut)
		}
		if _, errOut, code := runCLI(t, tmp, "clone", "--key-file", wrongKey, bareRemote, filepath.Join(tmp, "failClone")); code == 0 {
			t.Fatalf("expected clone with wrong key to fail")
		} else if !strings.Contains(errOut, "wrong password or key") {
			t.Fatalf("expected wrong key error, got: %s", errOut)
		}

		out, errOut, code = runCLI(t, tmp, "clone", "--key-file", keyFile, bareRemote, repoB)
		if code != 0 {
			t.Fatalf("clone failed (%d): %s\n%s", code, out, errOut)
		}
		if got := runGitTest(t, repoB, "config", "--get", "remote.origin.url"); got != bareRemote {
			t.Fatalf("cloned remote.origin.url = %q, want clean URL %q", got, bareRemote)
		}
		if got := runGitTest(t, repoB, "config", "--get", "remote.origin.vcs"); got != "githidecrypt" {
			t.Fatalf("cloned remote.origin.vcs = %q, want githidecrypt", got)
		}
		if got := runGitTest(t, repoB, "remote", "get-url", "origin"); got != bareRemote {
			t.Fatalf("cloned git remote get-url origin = %q, want clean URL %q", got, bareRemote)
		}

		// 6. edit/commit/push from repoB and git pull in repoA
		runGitTest(t, repoB, "config", "user.name", "Bob")
		runGitTest(t, repoB, "config", "user.email", "bob@example.com")
		if err := os.WriteFile(filepath.Join(repoB, "notes.md"), []byte("# Top Secret\nUpdated by Bob\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoB, "add", "notes.md")
		runGitTest(t, repoB, "commit", "-m", "Update notes from Bob")
		runGitTest(t, repoB, "push")

		runGitTest(t, repoA, "pull")
		gotBytes, err := os.ReadFile(filepath.Join(repoA, "notes.md"))
		if err != nil || !strings.Contains(string(gotBytes), "Updated by Bob") {
			t.Fatalf("repoA pull did not receive Bob's update: %q err=%v", string(gotBytes), err)
		}
	})

	t.Run("raw-url-fetch-repaired-and-raw-push-blocked", func(t *testing.T) {
		tmp := t.TempDir()
		keyFile := filepath.Join(tmp, "vault.key")
		bareRemote := filepath.Join(tmp, "remote.git")
		repoA := filepath.Join(tmp, "repoA")
		repoB := filepath.Join(tmp, "repoB")
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repoA, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, errOut, code := runCLI(t, tmp, "keygen", "--out", keyFile); code != 0 {
			t.Fatalf("keygen failed: %s", errOut)
		}
		if _, errOut, code := runCLI(t, repoA, "init", "--key-file", keyFile, bareRemote); code != 0 {
			t.Fatalf("init failed: %s", errOut)
		}
		if _, err := os.Stat(filepath.Join(repoA, ".git", "hooks", "reference-transaction")); err != nil {
			t.Fatalf("reference-transaction hook not installed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(repoA, ".git", "hooks", "pre-push")); err != nil {
			t.Fatalf("pre-push hook not installed: %v", err)
		}
		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repoA, "notes.md"), []byte("first\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", "notes.md")
		runGitTest(t, repoA, "commit", "-m", "first secret commit")
		runGitTest(t, repoA, "push", "-u", "origin", "main")

		if _, errOut, code := runCLI(t, tmp, "clone", "--key-file", keyFile, bareRemote, repoB); code != 0 {
			t.Fatalf("clone failed: %s", errOut)
		}
		runGitTest(t, repoB, "config", "user.name", "Bob")
		runGitTest(t, repoB, "config", "user.email", "bob@example.com")

		// Advance the remote vault from repoA so the raw fetch would change origin/main.
		if err := os.WriteFile(filepath.Join(repoA, "notes.md"), []byte("second\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", "notes.md")
		runGitTest(t, repoA, "commit", "-m", "second secret commit")
		runGitTest(t, repoA, "push")
		wantOID := runGitTest(t, repoA, "rev-parse", "main")

		// Simulate a Git GUI that fetches the raw URL directly (bypassing remote.vcs).
		runGitTest(t, repoB, "fetch", "--no-tags", "--no-recurse-submodules", "--", bareRemote, "+refs/heads/main:refs/remotes/origin/main")
		if got := runGitTest(t, repoB, "rev-parse", "origin/main"); got != wantOID {
			t.Fatalf("origin/main after raw fetch = %s, want decrypted %s", got, wantOID)
		}
		if _, err := os.Stat(filepath.Join(repoB, "vault.json")); !os.IsNotExist(err) {
			t.Fatalf("raw fetch left vault.json in worktree: %v", err)
		}
		if logOut := runGitTest(t, repoB, "log", "-1", "--format=%s", "origin/main"); logOut != "second secret commit" {
			t.Fatalf("origin/main subject = %q, want plaintext commit", logOut)
		}

		// Explicit helper-scheme URLs also resolve the cached key by matching the configured remote URL.
		runGitTest(t, repoB, "fetch", "--no-tags", "githidecrypt::"+bareRemote, "+refs/heads/main:refs/remotes/origin/directtest")
		if got := runGitTest(t, repoB, "rev-parse", "origin/directtest"); got != wantOID {
			t.Fatalf("helper fetch via explicit scheme URL = %s, want decrypted %s", got, wantOID)
		}

		// Temporary refs (e.g. OpenChamber pull staging refs) are repaired too.
		tempRef := "refs/openchamber/network/test-op"
		runGitTest(t, repoB, "fetch", "--no-tags", "--no-recurse-submodules", "--", bareRemote, "+refs/heads/main:"+tempRef)
		if got := runGitTest(t, repoB, "rev-parse", tempRef); got != wantOID {
			t.Fatalf("%s after raw fetch = %s, want decrypted %s", tempRef, got, wantOID)
		}

		// A direct push to the raw URL must be blocked so plaintext never reaches the remote.
		rawPush := exec.Command("git", "push", "--", bareRemote, "HEAD:refs/heads/leak")
		rawPush.Dir = repoB
		rawPush.Env = gitexec.SanitizedEnv()
		pushOut, pushErr := rawPush.CombinedOutput()
		if pushErr == nil {
			t.Fatalf("expected raw URL push to be blocked, output: %s", string(pushOut))
		}
		if !strings.Contains(string(pushOut), "refusing direct push") {
			t.Fatalf("raw push output missing guard message: %s", string(pushOut))
		}
		if refs := runGitTest(t, bareRemote, "show-ref"); strings.Contains(refs, "refs/heads/leak") {
			t.Fatalf("blocked raw push still created leak branch on remote: %s", refs)
		}

		// Normal helper pull and push still work.
		runGitTest(t, repoB, "pull")
		if err := os.WriteFile(filepath.Join(repoB, "notes.md"), []byte("third\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoB, "add", "notes.md")
		runGitTest(t, repoB, "commit", "-m", "third secret commit")
		runGitTest(t, repoB, "push")

		// Refreshing an existing repo via `init` succeeds without a passphrase and keeps hooks installed.
		out, errOut, code := runCLI(t, repoB, "init")
		if code != 0 || !strings.Contains(out, "already initialized") {
			t.Fatalf("init refresh failed (%d): out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("init-and-rekey-reject-weak-passphrases", func(t *testing.T) {
		tmp := t.TempDir()
		bareRemote := filepath.Join(tmp, "remote.git")
		repo := filepath.Join(tmp, "repo")
		weakPass := filepath.Join(tmp, "weak.pass")
		strongPass := filepath.Join(tmp, "strong.pass")
		weakRotate := filepath.Join(tmp, "weak-rotate.pass")
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(weakPass, []byte("password1234\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(strongPass, []byte("silver-lantern-cobalt-voyage\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(weakRotate, []byte("qwertyuiopasdf\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		if _, errOut, code := runCLI(t, repo, "init", "--password-file", weakPass, bareRemote); code == 0 {
			t.Fatal("expected init with weak passphrase to fail")
		} else if !strings.Contains(errOut, "weak passphrase") {
			t.Fatalf("expected weak passphrase error, got: %s", errOut)
		}

		if _, errOut, code := runCLI(t, repo, "init", "--password-file", strongPass, bareRemote); code != 0 {
			t.Fatalf("init with strong passphrase failed: %s", errOut)
		}

		if _, errOut, code := runCLI(t, repo, "rekey", "--password-file", strongPass, "--new-password-file", weakRotate); code == 0 {
			t.Fatal("expected rekey to weak passphrase to fail")
		} else if !strings.Contains(errOut, "weak passphrase") {
			t.Fatalf("expected weak passphrase error from rekey, got: %s", errOut)
		}
	})

	t.Run("password-file-init-lock-status-unlock-and-init-refusal", func(t *testing.T) {
		tmp := t.TempDir()
		passFile := filepath.Join(tmp, "pass.txt")
		wrongPassFile := filepath.Join(tmp, "wrong.txt")
		if err := os.WriteFile(passFile, []byte("very-long-correct-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wrongPassFile, []byte("completely-wrong-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		bareRemote := filepath.Join(tmp, "remote.git")
		repoA := filepath.Join(tmp, "repoA")
		repoSecond := filepath.Join(tmp, "repoSecond")
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repoA, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repoSecond, 0o755); err != nil {
			t.Fatal(err)
		}

		if _, errOut, code := runCLI(t, repoA, "init", "--password-file", passFile, bareRemote); code != 0 {
			t.Fatalf("init failed: %s", errOut)
		}
		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repoA, "secret.txt"), []byte("hello"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", "secret.txt")
		runGitTest(t, repoA, "commit", "-m", "init secret")
		runGitTest(t, repoA, "push", "-u", "origin", "main")

		// status -> unlocked
		out, errOut, code := runCLI(t, repoA, "status")
		if code != 0 || !strings.Contains(out, "KeyStatus:     unlocked") {
			t.Fatalf("status unlocked got (%d) out=%q err=%q", code, out, errOut)
		}

		// lock -> status locked
		if _, errOut, code := runCLI(t, repoA, "lock"); code != 0 {
			t.Fatalf("lock failed: %s", errOut)
		}
		out, errOut, code = runCLI(t, repoA, "status")
		if code != 0 || !strings.Contains(out, "KeyStatus:     locked") {
			t.Fatalf("status locked got (%d) out=%q err=%q", code, out, errOut)
		}

		// unlock with wrong password -> rejected
		if _, errOut, code := runCLI(t, repoA, "unlock", "--password-file", wrongPassFile); code == 0 {
			t.Fatal("expected unlock with wrong password to fail")
		} else if !strings.Contains(errOut, "wrong password or key") {
			t.Fatalf("unexpected error on wrong unlock: %s", errOut)
		}

		// unlock with correct password -> verify succeeds
		if _, errOut, code := runCLI(t, repoA, "unlock", "--password-file", passFile); code != 0 {
			t.Fatalf("unlock failed: %s", errOut)
		}
		if out, errOut, code := runCLI(t, repoA, "verify"); code != 0 || !strings.Contains(out, "Vault verified OK") {
			t.Fatalf("verify after unlock failed (%d): %s\n%s", code, out, errOut)
		}

		// init on already-initialized remote without --force -> refused
		if _, errOut, code := runCLI(t, repoSecond, "init", "--password-file", passFile, bareRemote); code == 0 {
			t.Fatal("expected init on existing vault without --force to fail")
		} else if !strings.Contains(errOut, "already contains a githidecrypt vault") {
			t.Fatalf("unexpected error for duplicate init: %s", errOut)
		}
	})

	t.Run("rekey-password-to-keyfile-and-purge-history", func(t *testing.T) {
		tmp := t.TempDir()
		oldPass := filepath.Join(tmp, "old.pass")
		newPass := filepath.Join(tmp, "new.pass")
		newKey := filepath.Join(tmp, "rotated.key")
		bareRemote := filepath.Join(tmp, "remote.git")
		repoA := filepath.Join(tmp, "repoA")
		repoB := filepath.Join(tmp, "repoB")

		if err := os.WriteFile(oldPass, []byte("initial-very-long-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(newPass, []byte("rotated-very-long-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repoA, 0o755); err != nil {
			t.Fatal(err)
		}

		if _, errOut, code := runCLI(t, repoA, "init", "--password-file", oldPass, bareRemote); code != 0 {
			t.Fatalf("init failed: %s", errOut)
		}
		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repoA, "app.txt"), []byte("v1"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", "app.txt")
		runGitTest(t, repoA, "commit", "-m", "v1 commit")
		runGitTest(t, repoA, "push", "-u", "origin", "main")

		if _, errOut, code := runCLI(t, tmp, "keygen", "--out", newKey); code != 0 {
			t.Fatalf("keygen failed: %s", errOut)
		}

		// Rotate from oldPass -> newKey (fast-forward).
		out, errOut, code := runCLI(t, repoA, "rekey", "--new-key-file", newKey)
		if code != 0 {
			t.Fatalf("rekey to keyfile failed (%d): %s\n%s", code, out, errOut)
		}
		if !strings.Contains(out, "Re-encrypting objects:") || !strings.Contains(out, "Rekey complete") {
			t.Fatalf("expected progress and summary in rekey output, got:\n%s", out)
		}

		// Old password must fail on clone; new keyfile clones cleanly.
		if _, _, code := runCLI(t, tmp, "clone", "--password-file", oldPass, bareRemote, filepath.Join(tmp, "failOld")); code == 0 {
			t.Fatal("expected clone with old password after rekey to fail")
		}
		if _, errOut, code := runCLI(t, tmp, "clone", "--key-file", newKey, bareRemote, repoB); code != 0 {
			t.Fatalf("clone with new keyfile failed: %s", errOut)
		}

		// Push from repoB after rekey still works transparently.
		runGitTest(t, repoB, "config", "user.name", "Bob")
		runGitTest(t, repoB, "config", "user.email", "bob@example.com")
		if err := os.WriteFile(filepath.Join(repoB, "app.txt"), []byte("v2"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoB, "add", "app.txt")
		runGitTest(t, repoB, "commit", "-m", "v2 commit")
		runGitTest(t, repoB, "push")

		// Second rotation with --purge-history using newPass.
		out, errOut, code = runCLI(t, repoB, "rekey", "--new-password-file", newPass, "--purge-history")
		if code != 0 {
			t.Fatalf("rekey --purge-history failed (%d): %s\n%s", code, out, errOut)
		}
		if count := runGitTest(t, bareRemote, "rev-list", "--count", "main"); count != "1" {
			t.Fatalf("expected bare remote to have 1 commit after --purge-history, got %s", count)
		}
		out, errOut, code = runCLI(t, repoB, "verify", "--full")
		if code != 0 || !strings.Contains(out, "Mode:         full") {
			t.Fatalf("verify --full after rekey failed (%d): %s\n%s", code, out, errOut)
		}
	})

	t.Run("verify-quick-and-full-tamper", func(t *testing.T) {
		tmp := t.TempDir()
		passFile := filepath.Join(tmp, "pass.txt")
		if err := os.WriteFile(passFile, []byte("verify-full-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		bareRemote := filepath.Join(tmp, "remote.git")
		repo := filepath.Join(tmp, "repo")
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repo, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, errOut, code := runCLI(t, repo, "init", "--password-file", passFile, bareRemote); code != 0 {
			t.Fatalf("init failed: %s", errOut)
		}
		runGitTest(t, repo, "config", "user.name", "Alice")
		runGitTest(t, repo, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repo, "data.txt"), []byte("integrity-check"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repo, "add", "data.txt")
		runGitTest(t, repo, "commit", "-m", "data")
		runGitTest(t, repo, "push", "-u", "origin", "main")

		// Quick verify passes.
		out, errOut, code := runCLI(t, repo, "verify")
		if code != 0 || !strings.Contains(out, "Mode:         quick") {
			t.Fatalf("verify quick failed (%d): %s\n%s", code, out, errOut)
		}

		// Full verify passes with progress.
		out, errOut, code = runCLI(t, repo, "verify", "--full")
		if code != 0 || !strings.Contains(out, "Mode:         full") || !strings.Contains(out, "Reachable:    3") {
			t.Fatalf("verify --full failed (%d): %s\n%s", code, out, errOut)
		}

		// Corrupt an encrypted object in bareRemote; verify --full MUST fail.
		tip := runGitTest(t, bareRemote, "rev-parse", "main")
		treeLines := strings.Split(runGitTest(t, bareRemote, "ls-tree", "-r", "--name-only", tip), "\n")
		var objPath string
		for _, p := range treeLines {
			if strings.HasPrefix(p, "objects/") {
				objPath = p
				break
			}
		}
		blobOID := runGitTest(t, bareRemote, "rev-parse", tip+":"+objPath)
		var rawObj []byte
		if err := gitexec.CatFileBatch(bareRemote, []string{blobOID}, func(o gitexec.RawObject) error {
			rawObj = o.Content
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		tampered := append([]byte(nil), rawObj...)
		tampered[len(tampered)-1] ^= 0xff
		if _, err := gitexec.FastImportCommit(bareRemote, "main", tip, []gitexec.FastImportFile{
			{Path: objPath, Data: tampered},
		}, nil); err != nil {
			t.Fatal(err)
		}
		if _, errOut, code := runCLI(t, repo, "verify", "--full"); code == 0 {
			t.Fatal("expected verify --full to fail after 1-byte object corruption")
		} else if !strings.Contains(errOut, "integrity check failed") {
			t.Fatalf("unexpected error on tampered verify --full: %s", errOut)
		}
	})

	t.Run("recovery-key-create-unlock-clone-rekey-revoke", func(t *testing.T) {
		tmp := t.TempDir()
		pass1 := filepath.Join(tmp, "pass1.txt")
		pass2 := filepath.Join(tmp, "pass2.txt")
		rkFile := filepath.Join(tmp, "recovery.txt")
		rkFile2 := filepath.Join(tmp, "recovery2.txt")
		bareRemote := filepath.Join(tmp, "remote.git")
		repoA := filepath.Join(tmp, "repoA")
		repoB := filepath.Join(tmp, "repoB")

		if err := os.WriteFile(pass1, []byte("primary-passphrase-one\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pass2, []byte("rotated-passphrase-two\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repoA, 0o755); err != nil {
			t.Fatal(err)
		}

		if _, errOut, code := runCLI(t, repoA, "init", "--password-file", pass1, bareRemote); code != 0 {
			t.Fatalf("init failed: %s", errOut)
		}
		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repoA, "notes.txt"), []byte("recovery-test"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", "notes.txt")
		runGitTest(t, repoA, "commit", "-m", "commit")
		runGitTest(t, repoA, "push", "-u", "origin", "main")

		// Create recovery key.
		if _, errOut, code := runCLI(t, repoA, "recovery-key", "create", "--out", rkFile); code != 0 {
			t.Fatalf("recovery-key create failed: %s", errOut)
		}

		// Lock and unlock via recovery key.
		if _, errOut, code := runCLI(t, repoA, "lock"); code != 0 {
			t.Fatalf("lock failed: %s", errOut)
		}
		if _, errOut, code := runCLI(t, repoA, "unlock", "--recovery-key-file", rkFile); code != 0 {
			t.Fatalf("unlock via recovery key failed: %s", errOut)
		}

		// Clone via recovery key.
		if _, errOut, code := runCLI(t, tmp, "clone", "--recovery-key-file", rkFile, bareRemote, repoB); code != 0 {
			t.Fatalf("clone via recovery key failed: %s", errOut)
		}

		// Rekey using recovery key as old secret -> pass2; old recovery key must be invalidated.
		out, errOut, code := runCLI(t, repoA, "rekey", "--recovery-key-file", rkFile, "--new-password-file", pass2)
		if code != 0 {
			t.Fatalf("rekey via recovery key failed (%d): %s\n%s", code, out, errOut)
		}
		if !strings.Contains(out, "previous recovery key was invalidated") {
			t.Fatalf("expected invalidated recovery key notice, got:\n%s", out)
		}
		if _, _, code := runCLI(t, repoA, "unlock", "--recovery-key-file", rkFile); code == 0 {
			t.Fatal("expected old recovery key to fail after rekey")
		}

		// Create a new recovery key, then revoke it and verify unlock fails.
		if _, errOut, code := runCLI(t, repoA, "recovery-key", "create", "--out", rkFile2); code != 0 {
			t.Fatalf("recovery-key create 2 failed: %s", errOut)
		}
		if _, errOut, code := runCLI(t, repoA, "recovery-key", "revoke"); code != 0 {
			t.Fatalf("recovery-key revoke failed: %s", errOut)
		}
		if _, _, code := runCLI(t, repoA, "unlock", "--recovery-key-file", rkFile2); code == 0 {
			t.Fatal("expected revoked recovery key to fail")
		}
	})

	t.Run("combined-keyfile-and-password-file-lifecycle", func(t *testing.T) {
		tmp := t.TempDir()
		key1 := filepath.Join(tmp, "k1.key")
		key2 := filepath.Join(tmp, "k2.key")
		pass1 := filepath.Join(tmp, "p1.pass")
		pass2 := filepath.Join(tmp, "p2.pass")
		bareRemote := filepath.Join(tmp, "remote.git")
		repoA := filepath.Join(tmp, "repoA")
		repoB := filepath.Join(tmp, "repoB")
		repoC := filepath.Join(tmp, "repoC")

		if _, errOut, code := runCLI(t, tmp, "keygen", "--out", key1); code != 0 {
			t.Fatalf("keygen 1 failed: %s", errOut)
		}
		if _, errOut, code := runCLI(t, tmp, "keygen", "--out", key2); code != 0 {
			t.Fatalf("keygen 2 failed: %s", errOut)
		}
		if err := os.WriteFile(pass1, []byte("combined-pass-one-123\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pass2, []byte("combined-pass-two-456\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repoA, 0o755); err != nil {
			t.Fatal(err)
		}

		// init with both --key-file and --password-file
		if _, errOut, code := runCLI(t, repoA, "init", "--key-file", key1, "--password-file", pass1, bareRemote); code != 0 {
			t.Fatalf("init failed: %s", errOut)
		}
		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repoA, "twofactor.txt"), []byte("requires-both-factors\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", ".")
		runGitTest(t, repoA, "commit", "-m", "Add two-factor secret")
		runGitTest(t, repoA, "push", "-u", "origin", "main")

		// lock and verify single factors fail while combined pair succeeds
		if _, errOut, code := runCLI(t, repoA, "lock"); code != 0 {
			t.Fatalf("lock failed: %s", errOut)
		}
		if _, _, code := runCLI(t, repoA, "unlock", "--key-file", key1); code == 0 {
			t.Fatal("expected unlock with key-file alone to fail")
		}
		if _, _, code := runCLI(t, repoA, "unlock", "--password-file", pass1); code == 0 {
			t.Fatal("expected unlock with password-file alone to fail")
		}
		if _, errOut, code := runCLI(t, repoA, "unlock", "--key-file", key1, "--password-file", pass1); code != 0 {
			t.Fatalf("unlock with combined pair failed: %s", errOut)
		}

		// clone and verify with combined pair
		if _, errOut, code := runCLI(t, tmp, "clone", "--key-file", key1, "--password-file", pass1, bareRemote, repoB); code != 0 {
			t.Fatalf("clone with combined pair failed: %s", errOut)
		}
		got, err := os.ReadFile(filepath.Join(repoB, "twofactor.txt"))
		if err != nil || string(got) != "requires-both-factors\n" {
			t.Fatalf("cloned file mismatch: got %q err=%v", string(got), err)
		}
		if _, errOut, code := runCLI(t, repoB, "verify", "--key-file", key1, "--password-file", pass1, "--full"); code != 0 {
			t.Fatalf("verify --full with combined pair failed: %s", errOut)
		}

		// rekey to new combined pair
		if _, errOut, code := runCLI(t, repoA, "rekey", "--key-file", key1, "--password-file", pass1, "--new-key-file", key2, "--new-password-file", pass2); code != 0 {
			t.Fatalf("rekey to combined pair failed: %s", errOut)
		}
		if _, _, code := runCLI(t, tmp, "clone", "--key-file", key1, "--password-file", pass1, bareRemote, filepath.Join(tmp, "failOld")); code == 0 {
			t.Fatal("expected clone with old combined pair to fail after rekey")
		}
		if _, errOut, code := runCLI(t, tmp, "clone", "--key-file", key2, "--password-file", pass2, bareRemote, repoC); code != 0 {
			t.Fatalf("clone with new combined pair failed: %s", errOut)
		}
	})

	t.Run("combined-keyfile-and-interactive-password-cross-compat", func(t *testing.T) {
		tmp := t.TempDir()
		key1 := filepath.Join(tmp, "k1.key")
		key2 := filepath.Join(tmp, "k2.key")
		passFile := filepath.Join(tmp, "p1.pass")
		bareRemote := filepath.Join(tmp, "remote.git")
		repoA := filepath.Join(tmp, "repoA")
		repoB := filepath.Join(tmp, "repoB")

		if _, errOut, code := runCLI(t, tmp, "keygen", "--out", key1); code != 0 {
			t.Fatalf("keygen 1 failed: %s", errOut)
		}
		if _, errOut, code := runCLI(t, tmp, "keygen", "--out", key2); code != 0 {
			t.Fatalf("keygen 2 failed: %s", errOut)
		}
		const pw1 = "interactive-two-factor-pass1"
		const pw2 = "interactive-two-factor-pass2"
		if err := os.WriteFile(passFile, []byte(pw1+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(repoA, 0o755); err != nil {
			t.Fatal(err)
		}

		prevReader := interactivePasswordReader
		t.Cleanup(func() { interactivePasswordReader = prevReader })

		currentPW := pw1
		interactivePasswordReader = func(prompt string, confirm bool, minLen int) ([]byte, error) {
			return []byte(currentPW), nil
		}

		if _, errOut, code := runCLI(t, repoA, "init", "--key-file", key1, "--password", bareRemote); code != 0 {
			t.Fatalf("init --key-file --password failed: %s", errOut)
		}
		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repoA, "secret.txt"), []byte("cross-compat\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", ".")
		runGitTest(t, repoA, "commit", "-m", "Interactive combined commit")
		runGitTest(t, repoA, "push", "-u", "origin", "main")

		// Clone using --password-file with the exact same password -> cross-compatible!
		if _, errOut, code := runCLI(t, tmp, "clone", "--key-file", key1, "--password-file", passFile, bareRemote, repoB); code != 0 {
			t.Fatalf("clone with --password-file after interactive init failed: %s", errOut)
		}

		// Lock and unlock using interactive --password + --key-file
		if _, errOut, code := runCLI(t, repoA, "lock"); code != 0 {
			t.Fatalf("lock failed: %s", errOut)
		}
		if _, errOut, code := runCLI(t, repoA, "unlock", "--key-file", key1, "--password"); code != 0 {
			t.Fatalf("unlock --key-file --password failed: %s", errOut)
		}

		// Rekey to new keyfile + interactive --new-password
		currentPW = pw2
		if _, errOut, code := runCLI(t, repoA, "rekey", "--new-key-file", key2, "--new-password"); code != 0 {
			t.Fatalf("rekey --new-key-file --new-password failed: %s", errOut)
		}
		if _, errOut, code := runCLI(t, repoA, "lock"); code != 0 {
			t.Fatalf("lock 2 failed: %s", errOut)
		}
		if _, errOut, code := runCLI(t, repoA, "unlock", "--key-file", key2, "--password"); code != 0 {
			t.Fatalf("unlock after rekey failed: %s", errOut)
		}
	})

	t.Run("sha256-remote-auto-detect-push-verify-clone", func(t *testing.T) {
		tmp := t.TempDir()
		passFile := filepath.Join(tmp, "vault.pass")
		if err := os.WriteFile(passFile, []byte("sha256-auto-detect-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		bareRemote := filepath.Join(tmp, "remote-sha256.git")
		if err := gitexec.InitRepo(bareRemote, "sha256", "main", true); err != nil {
			t.Fatal(err)
		}
		remoteURL := "file://" + filepath.ToSlash(bareRemote)
		repoA := filepath.Join(tmp, "repoA")
		repoB := filepath.Join(tmp, "repoB")
		if err := os.MkdirAll(repoA, 0o755); err != nil {
			t.Fatal(err)
		}

		// init WITHOUT --object-format against an empty sha256 remote over file://
		out, errOut, code := runCLI(t, repoA, "init", "--password-file", passFile, remoteURL)
		if code != 0 {
			t.Fatalf("init failed (%d): %s\n%s", code, out, errOut)
		}
		gitDirA, err := gitexec.GitDir(repoA)
		if err != nil {
			t.Fatal(err)
		}
		fmtA, err := gitexec.ObjectFormat(gitDirA)
		if err != nil || fmtA != "sha256" {
			t.Fatalf("local ObjectFormat = %q (err=%v), want sha256", fmtA, err)
		}

		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repoA, "hello.txt"), []byte("sha256 remote works\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", ".")
		runGitTest(t, repoA, "commit", "-m", "Initial sha256 commit")
		runGitTest(t, repoA, "push", "-u", "origin", "main")

		out, errOut, code = runCLI(t, repoA, "verify", "--full")
		if code != 0 {
			t.Fatalf("verify --full failed (%d): %s\n%s", code, out, errOut)
		}
		if !strings.Contains(out, "ObjectFormat: sha256") {
			t.Fatalf("expected ObjectFormat: sha256 in verify output, got:\n%s", out)
		}

		out, errOut, code = runCLI(t, tmp, "clone", "--password-file", passFile, remoteURL, repoB)
		if code != 0 {
			t.Fatalf("clone failed (%d): %s\n%s", code, out, errOut)
		}
		gitDirB, err := gitexec.GitDir(repoB)
		if err != nil {
			t.Fatal(err)
		}
		fmtB, err := gitexec.ObjectFormat(gitDirB)
		if err != nil || fmtB != "sha256" {
			t.Fatalf("cloned repoB ObjectFormat = %q (err=%v), want sha256", fmtB, err)
		}
		if got, want := runGitTest(t, repoB, "rev-parse", "main"), runGitTest(t, repoA, "rev-parse", "main"); got != want {
			t.Fatalf("sha256 main OID mismatch: got %s want %s", got, want)
		}
		gotBytes, err := os.ReadFile(filepath.Join(repoB, "hello.txt"))
		if err != nil || string(gotBytes) != "sha256 remote works\n" {
			t.Fatalf("cloned hello.txt mismatch: got %q err=%v", string(gotBytes), err)
		}
	})

	t.Run("init-explicit-object-format-sha256-and-mismatch-guard", func(t *testing.T) {
		tmp := t.TempDir()
		passFile := filepath.Join(tmp, "vault.pass")
		if err := os.WriteFile(passFile, []byte("explicit-sha256-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		bareRemote := filepath.Join(tmp, "remote-sha1.git")
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}
		repoA := filepath.Join(tmp, "repoA")
		repoB := filepath.Join(tmp, "repoB")
		if err := os.MkdirAll(repoA, 0o755); err != nil {
			t.Fatal(err)
		}

		if _, errOut, code := runCLI(t, repoA, "init", "--object-format=sha256", "--password-file", passFile, bareRemote); code != 0 {
			t.Fatalf("init --object-format=sha256 failed: %s", errOut)
		}
		gitDirA, err := gitexec.GitDir(repoA)
		if err != nil {
			t.Fatal(err)
		}
		if gotFmt, err := gitexec.ObjectFormat(gitDirA); err != nil || gotFmt != "sha256" {
			t.Fatalf("local ObjectFormat = %q (err=%v), want sha256", gotFmt, err)
		}

		// Re-initializing an existing sha256 repo with --object-format=sha1 must fail.
		if _, errOut, code := runCLI(t, repoA, "init", "--object-format=sha1", "--force", "--password-file", passFile, bareRemote); code == 0 {
			t.Fatal("expected init --object-format=sha1 on existing sha256 repo to fail")
		} else if !strings.Contains(errOut, "does not match --object-format=sha1") {
			t.Fatalf("unexpected mismatch error: %s", errOut)
		}

		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repoA, "item.txt"), []byte("decoupled sha256 local on sha1 remote\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", ".")
		runGitTest(t, repoA, "commit", "-m", "SHA256 local over SHA1 remote")
		runGitTest(t, repoA, "push", "-u", "origin", "main")

		if _, errOut, code := runCLI(t, tmp, "clone", "--password-file", passFile, bareRemote, repoB); code != 0 {
			t.Fatalf("clone failed: %s", errOut)
		}
		gitDirB, err := gitexec.GitDir(repoB)
		if err != nil {
			t.Fatal(err)
		}
		if gotFmt, err := gitexec.ObjectFormat(gitDirB); err != nil || gotFmt != "sha256" {
			t.Fatalf("cloned repoB ObjectFormat = %q (err=%v), want sha256", gotFmt, err)
		}
	})

	t.Run("self-heal-stale-sha1-shadow-for-sha256-remote", func(t *testing.T) {
		tmp := t.TempDir()
		passFile := filepath.Join(tmp, "vault.pass")
		if err := os.WriteFile(passFile, []byte("self-heal-shadow-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		bareRemote := filepath.Join(tmp, "remote-sha256.git")
		if err := gitexec.InitRepo(bareRemote, "sha256", "main", true); err != nil {
			t.Fatal(err)
		}
		repoA := filepath.Join(tmp, "repoA")
		if err := gitexec.InitRepo(repoA, "sha1", "main", false); err != nil {
			t.Fatal(err)
		}
		gitDirA, err := gitexec.GitDir(repoA)
		if err != nil {
			t.Fatal(err)
		}

		// Simulate a stale sha1 shadow repository left over from an earlier failed push
		// (already has an orphan local commit on refs/heads/main, but no refs/remotes/vault/main).
		shadowDir := vault.ShadowDirForLocal(gitDirA, bareRemote)
		if err := gitexec.InitRepo(shadowDir, "sha1", vault.DefaultVaultBranch, true); err != nil {
			t.Fatal(err)
		}
		if _, err := gitexec.FastImportCommit(shadowDir, vault.DefaultVaultBranch, "", []gitexec.FastImportFile{
			{Path: "vault.json", Data: []byte(`{"version":1}`)},
		}, nil); err != nil {
			t.Fatal(err)
		}

		if _, errOut, code := runCLI(t, repoA, "init", "--password-file", passFile, bareRemote); code != 0 {
			t.Fatalf("init failed: %s", errOut)
		}
		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repoA, "healed.txt"), []byte("self-healed\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", ".")
		runGitTest(t, repoA, "commit", "-m", "Push heals shadow format")
		runGitTest(t, repoA, "push", "-u", "origin", "main")

		if gotFmt, err := gitexec.ObjectFormat(shadowDir); err != nil || gotFmt != "sha256" {
			t.Fatalf("expected shadow repo to self-heal to sha256, got %q (err=%v)", gotFmt, err)
		}
	})

	t.Run("init-force-overwrites-existing-vault-with-new-key-and-format", func(t *testing.T) {
		tmp := t.TempDir()
		pass1 := filepath.Join(tmp, "p1.pass")
		pass2 := filepath.Join(tmp, "p2.pass")
		if err := os.WriteFile(pass1, []byte("old-vault-passphrase-123\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pass2, []byte("new-vault-passphrase-456\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		bareRemote := filepath.Join(tmp, "remote-sha256.git")
		if err := gitexec.InitRepo(bareRemote, "sha256", "main", true); err != nil {
			t.Fatal(err)
		}

		// RepoA initializes a sha1 local vault on the sha256 remote with pass1 and pushes old.txt.
		repoA := filepath.Join(tmp, "repoA")
		if err := gitexec.InitRepo(repoA, "sha1", "main", false); err != nil {
			t.Fatal(err)
		}
		if _, errOut, code := runCLI(t, repoA, "init", "--password-file", pass1, bareRemote); code != 0 {
			t.Fatalf("repoA init failed: %s", errOut)
		}
		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repoA, "old.txt"), []byte("old secret\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", ".")
		runGitTest(t, repoA, "commit", "-m", "Old commit")
		runGitTest(t, repoA, "push", "-u", "origin", "main")

		// RepoB initializes with --force, --object-format=sha256, and pass2, overwriting the remote vault.
		repoB := filepath.Join(tmp, "repoB")
		if err := os.MkdirAll(repoB, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, errOut, code := runCLI(t, repoB, "init", "--force", "--object-format=sha256", "--password-file", pass2, bareRemote); code != 0 {
			t.Fatalf("repoB init --force failed: %s", errOut)
		}
		runGitTest(t, repoB, "config", "user.name", "Bob")
		runGitTest(t, repoB, "config", "user.email", "bob@example.com")
		if err := os.WriteFile(filepath.Join(repoB, "new.txt"), []byte("fresh secret\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoB, "add", ".")
		runGitTest(t, repoB, "commit", "-m", "Fresh sha256 repo")
		runGitTest(t, repoB, "push", "-u", "origin", "main")

		// Old passphrase must no longer work.
		if _, _, code := runCLI(t, tmp, "clone", "--password-file", pass1, bareRemote, filepath.Join(tmp, "failOld")); code == 0 {
			t.Fatal("expected clone with old passphrase to fail after init --force")
		}

		// New passphrase clones the fresh sha256 repo without old.txt.
		repoC := filepath.Join(tmp, "repoC")
		if _, errOut, code := runCLI(t, tmp, "clone", "--password-file", pass2, bareRemote, repoC); code != 0 {
			t.Fatalf("clone with new passphrase failed: %s", errOut)
		}
		gitDirC, err := gitexec.GitDir(repoC)
		if err != nil {
			t.Fatal(err)
		}
		if gotFmt, err := gitexec.ObjectFormat(gitDirC); err != nil || gotFmt != "sha256" {
			t.Fatalf("repoC ObjectFormat = %q (err=%v), want sha256", gotFmt, err)
		}
		if _, err := os.Stat(filepath.Join(repoC, "old.txt")); !os.IsNotExist(err) {
			t.Fatalf("expected old.txt to be gone after init --force, err=%v", err)
		}
		gotNew, err := os.ReadFile(filepath.Join(repoC, "new.txt"))
		if err != nil || string(gotNew) != "fresh secret\n" {
			t.Fatalf("repoC new.txt = %q err=%v", string(gotNew), err)
		}

		out, errOut, code := runCLI(t, repoB, "verify", "--full")
		if code != 0 {
			t.Fatalf("verify --full failed: %s\n%s", out, errOut)
		}
		if strings.Contains(out, "Orphans:") {
			t.Fatalf("expected zero orphan objects after init --force, got:\n%s", out)
		}
	})

	t.Run("init-force-overwrites-non-vault-remote-branch", func(t *testing.T) {
		tmp := t.TempDir()
		passFile := filepath.Join(tmp, "vault.pass")
		if err := os.WriteFile(passFile, []byte("overwrite-plain-remote-pass\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		bareRemote := filepath.Join(tmp, "plain-remote.git")
		if err := gitexec.InitRepo(bareRemote, "sha256", "main", true); err != nil {
			t.Fatal(err)
		}
		// Seed a plain non-vault commit on bareRemote/main.
		seedDir := filepath.Join(tmp, "seed")
		if err := gitexec.InitRepo(seedDir, "sha256", "main", false); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, seedDir, "config", "user.name", "Seed")
		runGitTest(t, seedDir, "config", "user.email", "seed@example.com")
		if err := os.WriteFile(filepath.Join(seedDir, "README.md"), []byte("plain repo\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, seedDir, "add", ".")
		runGitTest(t, seedDir, "commit", "-m", "Plain initial commit")
		runGitTest(t, seedDir, "push", bareRemote, "HEAD:refs/heads/main")

		repoA := filepath.Join(tmp, "repoA")
		if err := os.MkdirAll(repoA, 0o755); err != nil {
			t.Fatal(err)
		}
		// Without --force, init refuses to overwrite the non-vault branch.
		if _, errOut, code := runCLI(t, repoA, "init", "--password-file", passFile, bareRemote); code == 0 {
			t.Fatal("expected init without --force on non-vault branch to fail")
		} else if !strings.Contains(errOut, "--force") {
			t.Fatalf("expected --force hint, got: %s", errOut)
		}

		// With --force, init overwrites the branch with a fresh encrypted vault.
		if _, errOut, code := runCLI(t, repoA, "init", "--force", "--password-file", passFile, bareRemote); code != 0 {
			t.Fatalf("init --force on plain remote failed: %s", errOut)
		}
		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")
		if err := os.WriteFile(filepath.Join(repoA, "secret.txt"), []byte("encrypted now\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repoA, "add", ".")
		runGitTest(t, repoA, "commit", "-m", "First encrypted commit")
		runGitTest(t, repoA, "push", "-u", "origin", "main")

		if out, errOut, code := runCLI(t, repoA, "verify", "--full"); code != 0 {
			t.Fatalf("verify --full failed: %s\n%s", out, errOut)
		}
	})

	t.Run("commit-config-on-initialized-repo", func(t *testing.T) {
		tmp := t.TempDir()
		passFile := filepath.Join(tmp, "vault.pass")
		if err := os.WriteFile(passFile, []byte("commit-config-strong-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		bareRemote := filepath.Join(tmp, "remote.git")
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}
		repoA := filepath.Join(tmp, "repoA")
		if err := os.MkdirAll(repoA, 0o755); err != nil {
			t.Fatal(err)
		}

		if _, errOut, code := runCLI(t, repoA, "init", "--password-file", passFile, bareRemote); code != 0 {
			t.Fatalf("init failed: %s", errOut)
		}
		runGitTest(t, repoA, "config", "user.name", "Alice")
		runGitTest(t, repoA, "config", "user.email", "alice@example.com")

		commitAndPush := func(name, content string) {
			if err := os.WriteFile(filepath.Join(repoA, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			runGitTest(t, repoA, "add", ".")
			runGitTest(t, repoA, "commit", "-m", "Add "+name)
			runGitTest(t, repoA, "push", "-u", "origin", "main")
		}

		// 1. Default -> sync #1, real timestamp
		firstBefore := time.Now().UTC().Unix()
		commitAndPush("f1.txt", "1")
		firstAfter := time.Now().UTC().Unix()
		// 2. Fixed text "sync"
		if _, errOut, code := runCLI(t, repoA, "commit", "text", "sync"); code != 0 {
			t.Fatalf("commit text failed: %s", errOut)
		}
		commitAndPush("f2.txt", "2")
		// 3. Incremental text "backup" inc
		if _, errOut, code := runCLI(t, repoA, "commit", "text", "backup", "inc"); code != 0 {
			t.Fatalf("commit text inc failed: %s", errOut)
		}
		commitAndPush("f3.txt", "3")
		// 4. Date mode: related (day-rounded UTC)
		if _, errOut, code := runCLI(t, repoA, "commit", "date", "related"); code != 0 {
			t.Fatalf("commit date related failed: %s", errOut)
		}
		commitAndPush("f4.txt", "4")
		// 5. Date mode: real
		nowBefore := time.Now().UTC().Unix()
		if _, errOut, code := runCLI(t, repoA, "commit", "date", "real"); code != 0 {
			t.Fatalf("commit date real failed: %s", errOut)
		}
		commitAndPush("f5.txt", "5")
		nowAfter := time.Now().UTC().Unix()
		// 6. Date mode: null
		if _, errOut, code := runCLI(t, repoA, "commit", "date", "null"); code != 0 {
			t.Fatalf("commit date null failed: %s", errOut)
		}
		commitAndPush("f6.txt", "6")

		logLines := strings.Split(runGitTest(t, bareRemote, "log", "--format=%at|%s", "main"), "\n")
		if len(logLines) != 6 {
			t.Fatalf("expected 6 remote commits, got %d:\n%s", len(logLines), strings.Join(logLines, "\n"))
		}

		parseLine := func(idx int) (int64, string) {
			tsStr, msg, ok := strings.Cut(logLines[idx], "|")
			if !ok {
				t.Fatalf("malformed log line %q", logLines[idx])
			}
			ts, err := strconv.ParseInt(tsStr, 10, 64)
			if err != nil {
				t.Fatalf("parse timestamp %q: %v", tsStr, err)
			}
			return ts, msg
		}

		// Latest -> oldest:
		if ts, msg := parseLine(0); ts != 0 || msg != "backup #6" {
			t.Fatalf("commit 6 = (%d, %q), want (0, backup #6)", ts, msg)
		}
		if ts, msg := parseLine(1); msg != "backup #5" || ts < nowBefore-60 || ts > nowAfter+60 {
			t.Fatalf("commit 5 = (%d, %q), want real timestamp in [%d,%d] and backup #5", ts, msg, nowBefore-60, nowAfter+60)
		}
		if ts, msg := parseLine(2); msg != "backup #4" || ts <= 0 || ts%86400 != 0 {
			t.Fatalf("commit 4 = (%d, %q), want UTC midnight timestamp and backup #4", ts, msg)
		}
		if ts, msg := parseLine(3); msg != "backup #3" || ts < firstBefore-60 || ts > nowAfter+60 {
			t.Fatalf("commit 3 = (%d, %q), want real timestamp in [%d,%d] and backup #3", ts, msg, firstBefore-60, nowAfter+60)
		}
		if ts, msg := parseLine(4); msg != "sync" || ts < firstBefore-60 || ts > nowAfter+60 {
			t.Fatalf("commit 2 = (%d, %q), want real timestamp in [%d,%d] and sync", ts, msg, firstBefore-60, nowAfter+60)
		}
		if ts, msg := parseLine(5); msg != "sync #1" || ts < firstBefore-60 || ts > firstAfter+60 {
			t.Fatalf("commit 1 = (%d, %q), want real timestamp in [%d,%d] and sync #1", ts, msg, firstBefore-60, firstAfter+60)
		}

		// Verify commit show and status reflect current configuration.
		out, errOut, code := runCLI(t, repoA, "commit")
		if code != 0 || !strings.Contains(out, `CommitText: "backup" (incremental)`) || !strings.Contains(out, "CommitDate: null") {
			t.Fatalf("commit show unexpected: code=%d out=%q err=%q", code, out, errOut)
		}
		out, errOut, code = runCLI(t, repoA, "status")
		if code != 0 || !strings.Contains(out, `CommitText:    "backup" (incremental)`) || !strings.Contains(out, "CommitDate:    null") {
			t.Fatalf("status unexpected: code=%d out=%q err=%q", code, out, errOut)
		}
	})
}

func TestTransparentWorkflowAndRemoteOpacity(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping transparent workflow E2E test in -short mode")
	}

	binDir := t.TempDir()
	helperBin := filepath.Join(binDir, "git-remote-githidecrypt")
	buildCmd := exec.Command("go", "build", "-o", helperBin, "../../cmd/git-remote-githidecrypt")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build git-remote-githidecrypt: %v\n%s", err, string(out))
	}
	cliBin := filepath.Join(binDir, "githidecrypt")
	buildCLICmd := exec.Command("go", "build", "-o", cliBin, "../../cmd/githidecrypt")
	if out, err := buildCLICmd.CombinedOutput(); err != nil {
		t.Fatalf("build githidecrypt: %v\n%s", err, string(out))
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	tmp := t.TempDir()
	passFile := filepath.Join(tmp, "vault.pass")
	if err := os.WriteFile(passFile, []byte("transparent-e2e-strong-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bareRemote := filepath.Join(tmp, "bare-remote.git")
	workDir := filepath.Join(tmp, "workspace")
	cloneDir := filepath.Join(tmp, "clone-check")

	if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Initialize encryption (no FUSE mount).
	if _, errOut, code := runCLI(t, workDir, "init", "--password-file", passFile, bareRemote); code != 0 {
		t.Fatalf("init failed: %s", errOut)
	}

	// 2. Create nested directories and files with sensitive names and contents.
	files := map[string]string{
		"docs/roadmap.md":          "# Q4 Acquisition Plan\nTarget: Acme Corp\n",
		"secrets/credentials.yaml": "db_password: hunter2-production\n",
		"src/auth_vault/token.go":  "package authvault\nconst SigningSecret = \"internal-hmac\"\n",
	}
	for rel, content := range files {
		full := filepath.Join(workDir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 3. Use standard Git commands exclusively.
	runGitTest(t, workDir, "config", "user.name", "Secret Author")
	runGitTest(t, workDir, "config", "user.email", "author@private.internal")
	runGitTest(t, workDir, "add", ".")
	runGitTest(t, workDir, "commit", "-m", "Secret launch roadmap")

	runGitTest(t, workDir, "checkout", "-b", "feature/confidential-billing")
	billingPath := filepath.Join(workDir, "billing", "stripe.env")
	if err := os.MkdirAll(filepath.Dir(billingPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(billingPath, []byte("STRIPE_LIVE_KEY=sk_live_topsecret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, workDir, "add", ".")
	runGitTest(t, workDir, "commit", "-m", "Add billing API keys")
	runGitTest(t, workDir, "checkout", "main")

	opacityPushBefore := time.Now().UTC().Unix()
	runGitTest(t, workDir, "push", "-u", "origin", "main")
	runGitTest(t, workDir, "push", "origin", "feature/confidential-billing")
	opacityPushAfter := time.Now().UTC().Unix()

	// 4. Audit the bare remote repository: only opaque objects, refs.enc, vault.json, and neutral metadata.
	refsOut := runGitTest(t, bareRemote, "show-ref")
	expectedRefLine := runGitTest(t, bareRemote, "rev-parse", "refs/heads/main") + " refs/heads/main"
	if refsOut != expectedRefLine {
		t.Fatalf("remote exposed unexpected refs:\n%s", refsOut)
	}

	logMeta := runGitTest(t, bareRemote, "log", "--format=%an|%ae|%at|%cn|%ce|%ct|%s", "main")
	logLines := strings.Split(logMeta, "\n")
	wantMessages := []string{"sync #2", "sync #1"}
	if len(logLines) != len(wantMessages) {
		t.Fatalf("expected %d remote sync commits, got %d:\n%s", len(wantMessages), len(logLines), logMeta)
	}
	for i, line := range logLines {
		parts := strings.Split(line, "|")
		if len(parts) != 7 {
			t.Fatalf("remote commit %d malformed: %q", i, line)
		}
		if parts[0] != "githidecrypt" || parts[1] != "noreply@githidecrypt.local" ||
			parts[3] != "githidecrypt" || parts[4] != "noreply@githidecrypt.local" || parts[6] != wantMessages[i] {
			t.Fatalf("remote commit %d leaked metadata or wrong sequence: got %q, want message %q", i, line, wantMessages[i])
		}
		for _, tsStr := range []string{parts[2], parts[5]} {
			ts, err := strconv.ParseInt(tsStr, 10, 64)
			if err != nil || ts < opacityPushBefore-60 || ts > opacityPushAfter+60 {
				t.Fatalf("remote commit %d timestamp %q outside real push window [%d,%d]", i, tsStr, opacityPushBefore-60, opacityPushAfter+60)
			}
		}
	}

	treeNames := strings.Split(runGitTest(t, bareRemote, "ls-tree", "-r", "--name-only", "main"), "\n")
	if len(treeNames) < 5 {
		t.Fatalf("expected encrypted objects + vault.json + refs.enc, got: %v", treeNames)
	}
	for _, p := range treeNames {
		if p == "vault.json" || p == "refs.enc" {
			continue
		}
		if !strings.HasPrefix(p, "objects/") || !strings.HasSuffix(p, ".enc") {
			t.Fatalf("remote exposed non-encrypted path: %q", p)
		}
	}

	allRemoteRaw := runGitTest(t, bareRemote, "cat-file", "--batch-all-objects", "--batch")
	sensitiveTerms := []string{
		"roadmap.md", "credentials.yaml", "token.go", "stripe.env",
		"docs", "secrets", "auth_vault", "billing",
		"Acquisition", "Acme Corp", "hunter2-production", "SigningSecret", "sk_live_topsecret",
		"Secret launch roadmap", "Add billing API keys",
		"Secret Author", "author@private.internal", "confidential-billing",
	}
	for _, term := range sensitiveTerms {
		if strings.Contains(allRemoteRaw, term) {
			t.Fatalf("remote opacity check failed: found plaintext %q in bare remote", term)
		}
	}

	// 5. Clone into another directory and confirm exact files, commits, and branches roundtrip.
	if _, errOut, code := runCLI(t, tmp, "clone", "--password-file", passFile, bareRemote, cloneDir); code != 0 {
		t.Fatalf("clone failed: %s", errOut)
	}
	for rel, want := range files {
		got, err := os.ReadFile(filepath.Join(cloneDir, rel))
		if err != nil {
			t.Fatalf("read cloned file %s: %v", rel, err)
		}
		if string(got) != want {
			t.Fatalf("cloned file %s mismatch: got %q want %q", rel, string(got), want)
		}
	}
	if got, want := runGitTest(t, cloneDir, "rev-parse", "main"), runGitTest(t, workDir, "rev-parse", "main"); got != want {
		t.Fatalf("cloned main OID mismatch: got %s want %s", got, want)
	}
	if got, want := runGitTest(t, cloneDir, "rev-parse", "origin/feature/confidential-billing"), runGitTest(t, workDir, "rev-parse", "feature/confidential-billing"); got != want {
		t.Fatalf("cloned branch OID mismatch: got %s want %s", got, want)
	}
	if msg := runGitTest(t, cloneDir, "log", "-n", "1", "--format=%s", "main"); msg != "Secret launch roadmap" {
		t.Fatalf("cloned commit message mismatch: %q", msg)
	}
}

func runCLI(t *testing.T, dir string, args ...string) (string, string, int) {
	t.Helper()
	t.Chdir(dir)
	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	return stdout.String(), stderr.String(), code
}

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = gitexec.SanitizedEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s failed: %v\n%s", strings.Join(args, " "), err, string(out))
	}
	return strings.TrimSpace(string(out))
}
