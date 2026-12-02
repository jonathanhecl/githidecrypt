package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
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
	})

	t.Run("unknown-command", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := Run([]string{"nope"}, &out, &errBuf); code != 2 {
			t.Fatalf("unknown command exit code = %d, want 2", code)
		}
	})

	t.Run("mutually-exclusive-key-flags", func(t *testing.T) {
		for _, sub := range [][]string{
			{"init", "--password-file", "p", "--key-file", "k", "/tmp/r"},
			{"clone", "--password-file", "p", "--key-file", "k", "/tmp/r"},
			{"unlock", "--password-file", "p", "--key-file", "k"},
			{"verify", "--password-file", "p", "--key-file", "k"},
			{"mount", "--password-file", "p", "--key-file", "k", "/tmp/a", "/tmp/b"},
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
