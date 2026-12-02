package vault

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
)

func testKeySet(t *testing.T, secret string) (*crypto.KeySet, crypto.Argon2Params, *crypto.LocalKeyRecord) {
	t.Helper()
	params := crypto.Argon2Params{
		Salt:    bytes.Repeat([]byte{0x42}, 32),
		Time:    1,
		Memory:  16 * 1024,
		Threads: 1,
		KeyLen:  32,
	}
	mk, err := crypto.DeriveMasterKey([]byte(secret), params)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := crypto.DeriveKeySet(mk, params.Salt)
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := NewHeader(ks, params)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := crypto.NewLocalKeyRecord(mk, params, hdr.KeyCheck)
	if err != nil {
		t.Fatal(err)
	}
	crypto.ZeroBytes(mk)
	return ks, params, rec
}

func TestHeaderAndVerifyKey(t *testing.T) {
	ks1, params, _ := testKeySet(t, "passphrase-one-strong")
	defer ks1.Zero()
	ks2, _, _ := testKeySet(t, "passphrase-two-wrong")
	defer ks2.Zero()

	hdr, err := NewHeader(ks1, params)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hdr.MarshalJSONBytes()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseHeader(raw)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}

	t.Run("valid-key", func(t *testing.T) {
		if err := parsed.VerifyKey(ks1); err != nil {
			t.Fatalf("VerifyKey failed: %v", err)
		}
	})
	t.Run("wrong-key", func(t *testing.T) {
		if err := parsed.VerifyKey(ks2); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("VerifyKey got %v, want ErrWrongKey", err)
		}
	})
}

func TestRefsAndObjectAntiSwap(t *testing.T) {
	ks, _, _ := testKeySet(t, "super-secret-passphrase")
	defer ks.Zero()

	state := &RefState{
		Version:      VaultVersion,
		ObjectFormat: "sha1",
		Head:         "refs/heads/main",
		Refs: map[string]string{
			"refs/heads/main": strings.Repeat("a", 40),
			"refs/tags/v1":    strings.Repeat("b", 40),
		},
	}
	encRefs, err := EncryptRefs(ks, state)
	if err != nil {
		t.Fatal(err)
	}
	decRefs, err := DecryptRefs(ks, encRefs)
	if err != nil {
		t.Fatal(err)
	}
	if decRefs.Head != state.Head || decRefs.Refs["refs/heads/main"] != state.Refs["refs/heads/main"] {
		t.Fatalf("refs roundtrip mismatch: %+v", decRefs)
	}

	oidA := strings.Repeat("1", 40)
	oidB := strings.Repeat("2", 40)
	objA := gitexec.RawObject{OID: oidA, Type: "blob", Content: []byte("secret-payload-a")}
	_, pathA, cipherA, err := EncryptObject(ks, objA)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pathA, "objects/") || !strings.HasSuffix(pathA, ".enc") {
		t.Fatalf("unexpected object path %q", pathA)
	}

	gotA, err := DecryptObject(ks, oidA, cipherA)
	if err != nil {
		t.Fatalf("DecryptObject A: %v", err)
	}
	if !bytes.Equal(gotA.Content, objA.Content) || gotA.Type != "blob" {
		t.Fatalf("unexpected decrypted object: %+v", gotA)
	}

	// Attempting to decrypt object A's ciphertext under object B's OID must fail AAD auth.
	if _, err := DecryptObject(ks, oidB, cipherA); err == nil {
		t.Fatal("expected anti-swap AAD rejection when decrypting under wrong OID")
	}
}

func runCmd(t *testing.T, dir string, args ...string) string {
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

func TestStorePushFetchVerifyAndTamperDetection(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping vault integration test in -short mode")
	}

	tmp := t.TempDir()
	localA := filepath.Join(tmp, "repoA")
	bareRemote := filepath.Join(tmp, "remote.git")
	localB := filepath.Join(tmp, "repoB")

	if err := gitexec.InitRepo(localA, "sha1", "main", false); err != nil {
		t.Fatal(err)
	}
	if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
		t.Fatal(err)
	}
	if err := gitexec.InitRepo(localB, "sha1", "main", false); err != nil {
		t.Fatal(err)
	}

	runCmd(t, localA, "config", "user.name", "Alice")
	runCmd(t, localA, "config", "user.email", "alice@example.com")
	if err := os.MkdirAll(filepath.Join(localA, "secrets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localA, "secrets", "keys.txt"), []byte("top-secret-api-token"), 0o644); err != nil {
		t.Fatal(err)
	}
	runCmd(t, localA, "add", ".")
	runCmd(t, localA, "commit", "-m", "Add secret keys")

	gitDirA, err := gitexec.GitDir(localA)
	if err != nil {
		t.Fatal(err)
	}
	gitDirB, err := gitexec.GitDir(localB)
	if err != nil {
		t.Fatal(err)
	}

	ks, _, rec := testKeySet(t, "integration-vault-secret")
	defer ks.Zero()

	storeA := NewStore(gitDirA, bareRemote, DefaultVaultBranch)
	results, err := storeA.PushRefs(gitDirA, ks, rec, []PushSpec{
		{Src: "refs/heads/main", Dst: "refs/heads/main"},
	})
	if err != nil {
		t.Fatalf("PushRefs: %v", err)
	}
	if len(results) != 1 || !results[0].OK {
		t.Fatalf("unexpected push results: %+v", results)
	}

	// Audit bareRemote opacity.
	remoteTree := runCmd(t, bareRemote, "ls-tree", "-r", "--name-only", "main")
	lines := strings.Split(remoteTree, "\n")
	if len(lines) < 5 {
		t.Fatalf("expected vault.json + refs.enc + 3 objects, got: %v", lines)
	}
	for _, p := range lines {
		if p != HeaderFile && p != RefsFile {
			if _, ok := ParseOpaqueIDFromPath(p); !ok {
				t.Fatalf("unexpected non-opaque path in remote: %q", p)
			}
		}
	}
	logMeta := runCmd(t, bareRemote, "log", "-n", "1", "--format=%an|%ae|%cn|%ce|%s", "main")
	if logMeta != "githidecrypt|noreply@githidecrypt.local|githidecrypt|noreply@githidecrypt.local|sync" {
		t.Fatalf("unexpected remote commit metadata: %q", logMeta)
	}

	// Fetch into repoB.
	storeB := NewStore(gitDirB, bareRemote, DefaultVaultBranch)
	snapB, err := storeB.Sync()
	if err != nil {
		t.Fatalf("storeB.Sync: %v", err)
	}
	stateB, err := storeB.LoadState(snapB, ks)
	if err != nil {
		t.Fatalf("storeB.LoadState: %v", err)
	}
	mainOID := stateB.Refs["refs/heads/main"]
	if mainOID == "" {
		t.Fatal("missing refs/heads/main in decrypted state")
	}
	fetched, err := storeB.FetchObjects(gitDirB, snapB, ks, stateB.ObjectFormat, []string{mainOID})
	if err != nil {
		t.Fatalf("FetchObjects: %v", err)
	}
	if fetched != 4 {
		t.Fatalf("fetched = %d objects, want 4", fetched)
	}
	if got := runCmd(t, localB, "cat-file", "-p", mainOID+":secrets/keys.txt"); got != "top-secret-api-token" {
		t.Fatalf("decrypted file content mismatch: %q", got)
	}

	// VerifyAll succeeds.
	rep, err := storeB.VerifyAll(snapB, ks)
	if err != nil {
		t.Fatalf("VerifyAll: %v", err)
	}
	if rep.ObjectCount != 4 || rep.RefCount != 1 {
		t.Fatalf("unexpected VerifyReport: %+v", rep)
	}

	// Tamper 1 byte in one encrypted object inside bareRemote and confirm VerifyAll catches it.
	var anyObjPath string
	for p := range snapB.Tree {
		if strings.HasPrefix(p, "objects/") {
			anyObjPath = p
			break
		}
	}
	origBytes, err := gitexecLsBlob(t, bareRemote, snapB.Tree[anyObjPath])
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), origBytes...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := gitexec.FastImportCommit(bareRemote, DefaultVaultBranch, snapB.TipOID, []gitexec.FastImportFile{
		{Path: anyObjPath, Data: tampered},
	}, nil); err != nil {
		t.Fatal(err)
	}
	snapTampered, err := storeB.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storeB.VerifyAll(snapTampered, ks); err == nil {
		t.Fatal("expected VerifyAll to detect 1-byte tampering")
	}
}

func gitexecLsBlob(t *testing.T, repoDir, blobOID string) ([]byte, error) {
	t.Helper()
	var data []byte
	err := gitexec.CatFileBatch(repoDir, []string{blobOID}, func(obj gitexec.RawObject) error {
		data = obj.Content
		return nil
	})
	return data, err
}
