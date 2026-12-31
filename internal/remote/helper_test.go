package remote

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
)

func TestHelperProtocolUnits(t *testing.T) {
	tmp := t.TempDir()
	localDir := filepath.Join(tmp, "local")
	bareRemote := filepath.Join(tmp, "remote.git")
	if err := gitexec.InitRepo(localDir, "sha1", "main", false); err != nil {
		t.Fatal(err)
	}
	if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
		t.Fatal(err)
	}
	gitDir, err := gitexec.GitDir(localDir)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("capabilities-options-empty-list", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		in := strings.NewReader("capabilities\noption verbosity 1\noption object-format true\noption check-connectivity true\nlist\n\n")
		h := &Helper{
			RemoteName:  "origin",
			RemoteURL:   "githidecrypt::" + bareRemote,
			LocalGitDir: gitDir,
			In:          in,
			Out:         &out,
			Err:         &errBuf,
		}
		if err := h.Run(); err != nil {
			t.Fatalf("Helper.Run: %v", err)
		}
		want := "fetch\npush\noption\nobject-format\n\nok\nok\nunsupported\n:object-format sha1\n\n"
		if out.String() != want {
			t.Fatalf("got output:\n%q\nwant:\n%q", out.String(), want)
		}
	})

	t.Run("dry-run-push-does-not-modify-remote", func(t *testing.T) {
		// Create a commit locally.
		if err := os.WriteFile(filepath.Join(localDir, "a.txt"), []byte("hello"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmd(t, localDir, nil, "config", "user.name", "Tester")
		runGitCmd(t, localDir, nil, "config", "user.email", "tester@example.com")
		runGitCmd(t, localDir, nil, "add", "a.txt")
		runGitCmd(t, localDir, nil, "commit", "-m", "init")

		params := crypto.Argon2Params{Salt: bytes.Repeat([]byte{0x12}, 32), Time: 1, Memory: 16 * 1024, Threads: 1, KeyLen: 32}
		mk, err := crypto.DeriveMasterKey([]byte("dry-run-secret"), params)
		if err != nil {
			t.Fatal(err)
		}
		defer crypto.ZeroBytes(mk)
		ks, err := crypto.DeriveKeySet(mk, params.Salt)
		if err != nil {
			t.Fatal(err)
		}
		defer ks.Zero()
		hdr, err := vault.NewHeader(ks, params)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := crypto.NewLocalKeyRecord(mk, params, hdr.KeyCheck)
		if err != nil {
			t.Fatal(err)
		}
		if err := crypto.SaveLocalKey(gitDir, "origin", rec); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		in := strings.NewReader("capabilities\noption dry-run true\npush refs/heads/main:refs/heads/main\n\n")
		h := &Helper{
			RemoteName:  "origin",
			RemoteURL:   bareRemote,
			LocalGitDir: gitDir,
			In:          in,
			Out:         &out,
			Err:         &errBuf,
		}
		if err := h.Run(); err != nil {
			t.Fatalf("Helper.Run dry-run: %v", err)
		}
		if !strings.Contains(out.String(), "ok refs/heads/main\n") {
			t.Fatalf("expected ok refs/heads/main in dry-run output, got %q", out.String())
		}
		showCmd := exec.Command("git", "show-ref")
		showCmd.Dir = bareRemote
		showCmd.Env = gitexec.SanitizedEnv()
		if refsOut, err := showCmd.CombinedOutput(); err == nil || len(bytes.TrimSpace(refsOut)) > 0 {
			t.Fatalf("expected bareRemote to remain empty after dry-run, err=%v out=%q", err, string(refsOut))
		}
	})
}

func TestEndToEndGitRemoteHelper(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping end-to-end git remote-helper test in -short mode")
	}

	binDir := t.TempDir()
	helperBin := filepath.Join(binDir, "git-remote-githidecrypt")
	buildCmd := exec.Command("go", "build", "-o", helperBin, "../../cmd/git-remote-githidecrypt")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build git-remote-githidecrypt: %v\n%s", err, string(out))
	}

	pathEnv := "PATH=" + binDir + string(os.PathListSeparator) + os.Getenv("PATH")

	t.Run("sha1-full-lifecycle-and-opacity-audit", func(t *testing.T) {
		tmp := t.TempDir()
		repoA := filepath.Join(tmp, "repoA")
		bareRemote := filepath.Join(tmp, "remote.git")
		repoB := filepath.Join(tmp, "repoB")
		passFile := filepath.Join(tmp, "vault.pass")
		if err := os.WriteFile(passFile, []byte("super-long-passphrase-for-e2e\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := gitexec.InitRepo(repoA, "sha1", "main", false); err != nil {
			t.Fatal(err)
		}
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}

		gitDirA, err := gitexec.GitDir(repoA)
		if err != nil {
			t.Fatal(err)
		}

		// Configure origin with githidecrypt:: and store local key.
		runGitCmd(t, repoA, []string{pathEnv}, "config", "user.name", "Alice")
		runGitCmd(t, repoA, []string{pathEnv}, "config", "user.email", "alice@secret.local")
		runGitCmd(t, repoA, []string{pathEnv}, "remote", "add", "origin", "githidecrypt::"+bareRemote)

		params := crypto.Argon2Params{Salt: bytes.Repeat([]byte{0x77}, 32), Time: 1, Memory: 16 * 1024, Threads: 1, KeyLen: 32}
		mk, err := crypto.DeriveMasterKey([]byte("super-long-passphrase-for-e2e"), params)
		if err != nil {
			t.Fatal(err)
		}
		ks, err := crypto.DeriveKeySet(mk, params.Salt)
		if err != nil {
			t.Fatal(err)
		}
		hdr, err := vault.NewHeader(ks, params)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := crypto.NewLocalKeyRecord(mk, params, hdr.KeyCheck)
		if err != nil {
			t.Fatal(err)
		}
		crypto.ZeroBytes(mk)
		ks.Zero()
		if err := crypto.SaveLocalKey(gitDirA, "origin", rec); err != nil {
			t.Fatal(err)
		}

		// Create nested files, sensitive commit message, feature branch, lightweight and annotated tags.
		if err := os.MkdirAll(filepath.Join(repoA, "secret"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repoA, "src"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoA, "secret", "payroll.txt"), []byte("CEO_SALARY=999999\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoA, "src", "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmd(t, repoA, []string{pathEnv}, "add", ".")
		runGitCmd(t, repoA, []string{pathEnv}, "commit", "-m", "Add CEO salaries")
		runGitCmd(t, repoA, []string{pathEnv}, "tag", "v0.1")
		runGitCmd(t, repoA, []string{pathEnv}, "checkout", "-b", "feat/top-secret")
		if err := os.WriteFile(filepath.Join(repoA, "secret", "roadmap.txt"), []byte("Project X launch\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmd(t, repoA, []string{pathEnv}, "add", ".")
		runGitCmd(t, repoA, []string{pathEnv}, "commit", "-m", "Add secret roadmap")
		runGitCmd(t, repoA, []string{pathEnv}, "tag", "-a", "v1.0", "-m", "Top secret release v1.0")
		runGitCmd(t, repoA, []string{pathEnv}, "checkout", "main")

		// Push transparently with standard git push (NO env vars!).
		pushBefore := time.Now().UTC().Unix()
		runGitCmd(t, repoA, []string{pathEnv}, "push", "origin", "main", "feat/top-secret", "--tags")
		pushAfter := time.Now().UTC().Unix()

		// Opacity audit on bareRemote.
		refsOut := runGitCmd(t, bareRemote, nil, "show-ref")
		if refsOut != runGitCmd(t, bareRemote, nil, "rev-parse", "refs/heads/main")+" refs/heads/main" {
			t.Fatalf("bare remote exposed extra refs:\n%s", refsOut)
		}
		logMeta := runGitCmd(t, bareRemote, nil, "log", "--format=%an|%ae|%at|%cn|%ce|%ct|%s", "main")
		metaParts := strings.Split(logMeta, "|")
		if len(metaParts) != 7 || metaParts[0] != "githidecrypt" || metaParts[1] != "noreply@githidecrypt.local" ||
			metaParts[3] != "githidecrypt" || metaParts[4] != "noreply@githidecrypt.local" || metaParts[6] != "sync #1" {
			t.Fatalf("bare remote leaked commit metadata:\n%s", logMeta)
		}
		for _, tsStr := range []string{metaParts[2], metaParts[5]} {
			ts, err := strconv.ParseInt(tsStr, 10, 64)
			if err != nil || ts < pushBefore-60 || ts > pushAfter+60 {
				t.Fatalf("bare remote timestamp %q outside real push window [%d,%d]", tsStr, pushBefore-60, pushAfter+60)
			}
		}
		treeNames := strings.Split(runGitCmd(t, bareRemote, nil, "ls-tree", "-r", "--name-only", "main"), "\n")
		for _, p := range treeNames {
			if p != vault.HeaderFile && p != vault.RefsFile {
				if _, ok := vault.ParseOpaqueIDFromPath(p); !ok {
					t.Fatalf("unexpected non-opaque path in remote tree: %q", p)
				}
			}
		}

		// Scan every blob in bareRemote for plaintext leaks.
		allRaw := runGitCmd(t, bareRemote, nil, "cat-file", "--batch-all-objects", "--batch")
		forbidden := []string{"payroll", "CEO", "999999", "top-secret", "roadmap", "Project X", "v1.0", "main.go", "Alice", "alice@secret.local"}
		for _, word := range forbidden {
			if strings.Contains(allRaw, word) {
				t.Fatalf("opacity audit failed: bare remote contains plaintext %q", word)
			}
		}

		// Clone into repoB using GITHIDECRYPT_PASSWORD_FILE.
		runGitCmd(t, tmp, []string{pathEnv, crypto.EnvPasswordFile + "=" + passFile}, "clone", "githidecrypt::"+bareRemote, repoB)

		// Compare branch OIDs, tag OIDs, and file contents.
		if got, want := runGitCmd(t, repoB, nil, "rev-parse", "refs/heads/main"), runGitCmd(t, repoA, nil, "rev-parse", "refs/heads/main"); got != want {
			t.Fatalf("main OID mismatch: got %s want %s", got, want)
		}
		if got, want := runGitCmd(t, repoB, nil, "rev-parse", "refs/remotes/origin/feat/top-secret"), runGitCmd(t, repoA, nil, "rev-parse", "refs/heads/feat/top-secret"); got != want {
			t.Fatalf("feat/top-secret OID mismatch: got %s want %s", got, want)
		}
		if got, want := runGitCmd(t, repoB, nil, "rev-parse", "v1.0"), runGitCmd(t, repoA, nil, "rev-parse", "v1.0"); got != want {
			t.Fatalf("v1.0 tag OID mismatch: got %s want %s", got, want)
		}
		bContent, err := os.ReadFile(filepath.Join(repoB, "secret", "payroll.txt"))
		if err != nil || string(bContent) != "CEO_SALARY=999999\n" {
			t.Fatalf("repoB payroll content = %q err=%v", string(bContent), err)
		}

		// RepoB commits and pushes WITHOUT any env vars (proving local cached key works transparently!).
		runGitCmd(t, repoB, []string{pathEnv}, "config", "user.name", "Bob")
		runGitCmd(t, repoB, []string{pathEnv}, "config", "user.email", "bob@secret.local")
		if err := os.WriteFile(filepath.Join(repoB, "src", "helper.go"), []byte("package main\n// helper\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmd(t, repoB, []string{pathEnv}, "add", ".")
		runGitCmd(t, repoB, []string{pathEnv}, "commit", "-m", "Add helper from Bob")
		runGitCmd(t, repoB, []string{pathEnv}, "push", "origin", "main")

		// RepoA pulls transparently without env vars!
		runGitCmd(t, repoA, []string{pathEnv}, "pull", "origin", "main")
		if _, err := os.Stat(filepath.Join(repoA, "src", "helper.go")); err != nil {
			t.Fatalf("expected helper.go after pull in repoA: %v", err)
		}

		// Delete remote branch via standard git push.
		runGitCmd(t, repoA, []string{pathEnv}, "push", "origin", ":feat/top-secret")
		lsRemote := runGitCmd(t, repoB, []string{pathEnv}, "ls-remote", "origin")
		if strings.Contains(lsRemote, "feat/top-secret") {
			t.Fatalf("expected feat/top-secret to be deleted, ls-remote:\n%s", lsRemote)
		}

		// Non-fast-forward rejection and --force acceptance.
		runGitCmd(t, repoA, []string{pathEnv}, "commit", "--allow-empty", "-m", "Diverge A")
		runGitCmd(t, repoA, []string{pathEnv}, "push", "origin", "main")

		runGitCmd(t, repoB, []string{pathEnv}, "commit", "--allow-empty", "-m", "Diverge B")
		cmdReject := exec.Command("git", "push", "origin", "main")
		cmdReject.Dir = repoB
		cmdReject.Env = gitexec.SanitizedEnv(pathEnv)
		if out, err := cmdReject.CombinedOutput(); err == nil {
			t.Fatalf("expected non-fast-forward push to fail, output:\n%s", string(out))
		}
		runGitCmd(t, repoB, []string{pathEnv}, "push", "--force", "origin", "main")
	})

	t.Run("sha256-roundtrip", func(t *testing.T) {
		tmp := t.TempDir()
		repoA := filepath.Join(tmp, "repoA-256")
		bareRemote := filepath.Join(tmp, "remote-256.git")
		repoB := filepath.Join(tmp, "repoB-256")
		keyFile := filepath.Join(tmp, "master.key")
		if err := crypto.GenerateKeyFile(keyFile, false); err != nil {
			t.Fatal(err)
		}

		if err := gitexec.InitRepo(repoA, "sha256", "main", false); err != nil {
			t.Fatal(err)
		}
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}

		gitDirA, err := gitexec.GitDir(repoA)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := crypto.ReadSecret(crypto.KeySource{KeyFile: keyFile})
		if err != nil {
			t.Fatal(err)
		}
		params := crypto.Argon2Params{Salt: bytes.Repeat([]byte{0x99}, 32), Time: 1, Memory: 16 * 1024, Threads: 1, KeyLen: 32}
		mk, err := crypto.DeriveMasterKey(secret, params)
		if err != nil {
			t.Fatal(err)
		}
		ks, err := crypto.DeriveKeySet(mk, params.Salt)
		if err != nil {
			t.Fatal(err)
		}
		hdr, err := vault.NewHeader(ks, params)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := crypto.NewLocalKeyRecord(mk, params, hdr.KeyCheck)
		if err != nil {
			t.Fatal(err)
		}
		crypto.ZeroBytes(secret)
		crypto.ZeroBytes(mk)
		ks.Zero()
		if err := crypto.SaveLocalKey(gitDirA, "origin", rec); err != nil {
			t.Fatal(err)
		}

		runGitCmd(t, repoA, []string{pathEnv}, "config", "user.name", "Alice")
		runGitCmd(t, repoA, []string{pathEnv}, "config", "user.email", "alice@example.com")
		runGitCmd(t, repoA, []string{pathEnv}, "remote", "add", "origin", "githidecrypt::"+bareRemote)
		if err := os.WriteFile(filepath.Join(repoA, "sha256.txt"), []byte("sha256 works\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmd(t, repoA, []string{pathEnv}, "add", ".")
		runGitCmd(t, repoA, []string{pathEnv}, "commit", "-m", "SHA256 initial")
		runGitCmd(t, repoA, []string{pathEnv}, "push", "origin", "main")

		runGitCmd(t, tmp, []string{pathEnv, crypto.EnvKeyFile + "=" + keyFile}, "clone", "githidecrypt::"+bareRemote, repoB)

		gitDirB, err := gitexec.GitDir(repoB)
		if err != nil {
			t.Fatal(err)
		}
		fmtB, err := gitexec.ObjectFormat(gitDirB)
		if err != nil {
			t.Fatal(err)
		}
		if fmtB != "sha256" {
			t.Fatalf("cloned repoB object format = %q, want sha256", fmtB)
		}
		if got, want := runGitCmd(t, repoB, nil, "rev-parse", "main"), runGitCmd(t, repoA, nil, "rev-parse", "main"); got != want {
			t.Fatalf("sha256 main OID mismatch: got %s want %s", got, want)
		}
	})

	t.Run("combined-keyfile-and-password-file-env-clone", func(t *testing.T) {
		tmp := t.TempDir()
		repoA := filepath.Join(tmp, "repoA")
		repoB := filepath.Join(tmp, "repoB")
		bareRemote := filepath.Join(tmp, "remote-combined.git")
		keyFile := filepath.Join(tmp, "vault.key")
		passFile := filepath.Join(tmp, "vault.pass")
		if err := crypto.GenerateKeyFile(keyFile, false); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(passFile, []byte("remote-combined-passphrase\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := gitexec.InitRepo(repoA, "sha1", "main", false); err != nil {
			t.Fatal(err)
		}
		if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
			t.Fatal(err)
		}

		gitDirA, err := gitexec.GitDir(repoA)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := crypto.ReadSecret(crypto.KeySource{KeyFile: keyFile, PasswordFile: passFile})
		if err != nil {
			t.Fatal(err)
		}
		params := crypto.Argon2Params{Salt: bytes.Repeat([]byte{0x77}, 32), Time: 1, Memory: 16 * 1024, Threads: 1, KeyLen: 32}
		mk, err := crypto.DeriveMasterKey(secret, params)
		if err != nil {
			t.Fatal(err)
		}
		ks, err := crypto.DeriveKeySet(mk, params.Salt)
		if err != nil {
			t.Fatal(err)
		}
		hdr, err := vault.NewHeader(ks, params)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := crypto.NewLocalKeyRecord(mk, params, hdr.KeyCheck)
		if err != nil {
			t.Fatal(err)
		}
		crypto.ZeroBytes(secret)
		crypto.ZeroBytes(mk)
		ks.Zero()
		if err := crypto.SaveLocalKey(gitDirA, "origin", rec); err != nil {
			t.Fatal(err)
		}

		runGitCmd(t, repoA, []string{pathEnv}, "config", "user.name", "Alice")
		runGitCmd(t, repoA, []string{pathEnv}, "config", "user.email", "alice@example.com")
		runGitCmd(t, repoA, []string{pathEnv}, "remote", "add", "origin", "githidecrypt::"+bareRemote)
		if err := os.WriteFile(filepath.Join(repoA, "combined.txt"), []byte("both env vars required\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitCmd(t, repoA, []string{pathEnv}, "add", ".")
		runGitCmd(t, repoA, []string{pathEnv}, "commit", "-m", "Combined env test")
		runGitCmd(t, repoA, []string{pathEnv}, "push", "origin", "main")

		// Clone with keyfile alone must fail.
		failCmd := exec.Command("git", "clone", "githidecrypt::"+bareRemote, filepath.Join(tmp, "failOnlyKey"))
		failCmd.Dir = tmp
		failCmd.Env = gitexec.SanitizedEnv(pathEnv, crypto.EnvKeyFile+"="+keyFile)
		if out, err := failCmd.CombinedOutput(); err == nil {
			t.Fatalf("expected clone with only keyfile to fail, output:\n%s", string(out))
		}

		// Clone with both env vars succeeds.
		runGitCmd(t, tmp, []string{pathEnv, crypto.EnvKeyFile + "=" + keyFile, crypto.EnvPasswordFile + "=" + passFile}, "clone", "githidecrypt::"+bareRemote, repoB)
		got, err := os.ReadFile(filepath.Join(repoB, "combined.txt"))
		if err != nil || string(got) != "both env vars required\n" {
			t.Fatalf("cloned combined.txt mismatch: got %q err=%v", string(got), err)
		}
	})
}

func runGitCmd(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = gitexec.SanitizedEnv(extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s failed: %v\n%s", strings.Join(args, " "), err, string(out))
	}
	return strings.TrimSpace(string(out))
}
