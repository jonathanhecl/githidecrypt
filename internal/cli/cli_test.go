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
			{"unlock", "--password-file", "p", "--recovery-key-file", "r"},
			{"verify", "--password-file", "p", "--key-file", "k"},
			{"verify", "--key-file", "k", "--recovery-key-file", "r"},
			{"rekey", "--password-file", "p", "--key-file", "k"},
			{"rekey", "--new-password-file", "np", "--new-key-file", "nk"},
			{"recovery-key", "create", "--password-file", "p", "--key-file", "k"},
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

	runGitTest(t, workDir, "push", "-u", "origin", "main")
	runGitTest(t, workDir, "push", "origin", "feature/confidential-billing")

	// 4. Audit the bare remote repository: only opaque objects, refs.enc, vault.json, and neutral metadata.
	refsOut := runGitTest(t, bareRemote, "show-ref")
	expectedRefLine := runGitTest(t, bareRemote, "rev-parse", "refs/heads/main") + " refs/heads/main"
	if refsOut != expectedRefLine {
		t.Fatalf("remote exposed unexpected refs:\n%s", refsOut)
	}

	logMeta := runGitTest(t, bareRemote, "log", "--format=%an|%ae|%at|%cn|%ce|%ct|%s", "main")
	for _, line := range strings.Split(logMeta, "\n") {
		if line != "githidecrypt|noreply@githidecrypt.local|0|githidecrypt|noreply@githidecrypt.local|0|sync" {
			t.Fatalf("remote commit leaked metadata: %q", line)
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
