package vault

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
)

func testKeySet(t *testing.T, secret string) (*crypto.KeySet, crypto.Argon2Params, *crypto.LocalKeyRecord) {
	return testKeySetWithSalt(t, secret, 0x42)
}

func testKeySetWithSalt(t *testing.T, secret string, saltByte byte) (*crypto.KeySet, crypto.Argon2Params, *crypto.LocalKeyRecord) {
	t.Helper()
	params := crypto.Argon2Params{
		Salt:    bytes.Repeat([]byte{saltByte}, 32),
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
	if logMeta != "githidecrypt|noreply@githidecrypt.local|githidecrypt|noreply@githidecrypt.local|sync #1" {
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

func TestStoreRekeySmallVault(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping vault rekey integration test in -short mode")
	}

	for _, purgeHistory := range []bool{false, true} {
		name := "fast-forward"
		if purgeHistory {
			name = "purge-history"
		}
		t.Run(name, func(t *testing.T) {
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
			if err := os.WriteFile(filepath.Join(localA, "a.txt"), []byte("secret-one"), 0o644); err != nil {
				t.Fatal(err)
			}
			runCmd(t, localA, "add", "a.txt")
			runCmd(t, localA, "commit", "-m", "Commit one")
			runCmd(t, localA, "checkout", "-b", "feat/x")
			if err := os.WriteFile(filepath.Join(localA, "b.txt"), []byte("secret-two"), 0o644); err != nil {
				t.Fatal(err)
			}
			runCmd(t, localA, "add", "b.txt")
			runCmd(t, localA, "commit", "-m", "Commit two")
			runCmd(t, localA, "tag", "-a", "v1.0", "-m", "Release v1.0")
			runCmd(t, localA, "checkout", "main")

			gitDirA, err := gitexec.GitDir(localA)
			if err != nil {
				t.Fatal(err)
			}
			gitDirB, err := gitexec.GitDir(localB)
			if err != nil {
				t.Fatal(err)
			}

			ksOld, _, recOld := testKeySetWithSalt(t, "old-vault-secret-123", 0x11)
			defer ksOld.Zero()
			ksNew, paramsNew, _ := testKeySetWithSalt(t, "new-vault-secret-456", 0x22)
			defer ksNew.Zero()

			storeA := NewStore(gitDirA, bareRemote, DefaultVaultBranch)
			if _, err := storeA.PushRefs(gitDirA, ksOld, recOld, []PushSpec{
				{Src: "refs/heads/main", Dst: "refs/heads/main"},
				{Src: "refs/heads/feat/x", Dst: "refs/heads/feat/x"},
				{Src: "refs/tags/v1.0", Dst: "refs/tags/v1.0"},
			}); err != nil {
				t.Fatalf("PushRefs: %v", err)
			}

			snapBefore, err := storeA.Sync()
			if err != nil {
				t.Fatal(err)
			}
			oldObjPaths := make(map[string]bool)
			for p := range snapBefore.Tree {
				if strings.HasPrefix(p, "objects/") {
					oldObjPaths[p] = true
				}
			}

			var progressCalls int
			lastDone := 0
			rep, err := storeA.Rekey(ksOld, ksNew, paramsNew, RekeyOptions{
				PurgeHistory: purgeHistory,
				Progress: func(done, total int) {
					progressCalls++
					if done < lastDone || done > total {
						t.Fatalf("non-monotonic progress: done=%d last=%d total=%d", done, lastDone, total)
					}
					lastDone = done
				},
			})
			if err != nil {
				t.Fatalf("Rekey: %v", err)
			}
			if rep.ObjectCount != len(oldObjPaths) || rep.RefCount != 3 || progressCalls != rep.ObjectCount || lastDone != rep.ObjectCount {
				t.Fatalf("unexpected rekey report: %+v calls=%d lastDone=%d", rep, progressCalls, lastDone)
			}

			storeB := NewStore(gitDirB, bareRemote, DefaultVaultBranch)
			snapAfter, err := storeB.Sync()
			if err != nil {
				t.Fatal(err)
			}
			// Old key must fail.
			if _, err := storeB.LoadState(snapAfter, ksOld); !errors.Is(err, ErrWrongKey) {
				t.Fatalf("expected old key to fail with ErrWrongKey, got %v", err)
			}
			// Zero old object paths should remain in the current tree.
			for p := range snapAfter.Tree {
				if oldObjPaths[p] {
					t.Fatalf("old encrypted object path %q still present after rekey", p)
				}
			}

			// New key passes VerifyQuick & VerifyFull.
			qRep, err := storeB.VerifyQuick(snapAfter, ksNew)
			if err != nil {
				t.Fatalf("VerifyQuick after rekey: %v", err)
			}
			if qRep.Full || qRep.ObjectCount != rep.ObjectCount {
				t.Fatalf("unexpected VerifyQuick report: %+v", qRep)
			}
			fRep, err := storeB.VerifyFull(snapAfter, ksNew, nil)
			if err != nil {
				t.Fatalf("VerifyFull after rekey: %v", err)
			}
			if !fRep.Full || fRep.ReachableObjects != rep.ObjectCount {
				t.Fatalf("unexpected VerifyFull report: %+v", fRep)
			}

			// If purgeHistory=true, bareRemote must have exactly 1 commit.
			commitCount := runCmd(t, bareRemote, "rev-list", "--count", DefaultVaultBranch)
			if purgeHistory && commitCount != "1" {
				t.Fatalf("expected 1 commit on remote after purgeHistory, got %s", commitCount)
			}
			if !purgeHistory && commitCount != "2" {
				t.Fatalf("expected 2 commits on remote after fast-forward rekey, got %s", commitCount)
			}

			// Bare remote opacity audit: zero plaintext leaks.
			allRaw := runCmd(t, bareRemote, "cat-file", "--batch-all-objects", "--batch")
			for _, word := range []string{"secret-one", "secret-two", "Alice", "Commit one", "feat/x", "v1.0"} {
				if strings.Contains(allRaw, word) {
					t.Fatalf("opacity leak after rekey: %q", word)
				}
			}

			// Fetch into fresh repoB using new key and verify exact OIDs & file contents.
			stateAfter, err := storeB.LoadState(snapAfter, ksNew)
			if err != nil {
				t.Fatal(err)
			}
			wantTag := stateAfter.Refs["refs/tags/v1.0"]
			wantMain := stateAfter.Refs["refs/heads/main"]
			if _, err := storeB.FetchObjects(gitDirB, snapAfter, ksNew, stateAfter.ObjectFormat, []string{wantMain, wantTag}); err != nil {
				t.Fatalf("FetchObjects with new key: %v", err)
			}
			if got := runCmd(t, localB, "cat-file", "-p", wantTag+":b.txt"); got != "secret-two" {
				t.Fatalf("b.txt content mismatch after rekey: %q", got)
			}
		})
	}
}

func TestStoreVerifyQuickAndFull(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping vault verify integration test in -short mode")
	}

	tmp := t.TempDir()
	localDir := filepath.Join(tmp, "repo")
	bareRemote := filepath.Join(tmp, "remote.git")
	if err := gitexec.InitRepo(localDir, "sha1", "main", false); err != nil {
		t.Fatal(err)
	}
	if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
		t.Fatal(err)
	}
	runCmd(t, localDir, "config", "user.name", "Alice")
	runCmd(t, localDir, "config", "user.email", "alice@example.com")
	if err := os.WriteFile(filepath.Join(localDir, "file.txt"), []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	runCmd(t, localDir, "add", "file.txt")
	runCmd(t, localDir, "commit", "-m", "init")

	gitDir, err := gitexec.GitDir(localDir)
	if err != nil {
		t.Fatal(err)
	}
	ks, _, rec := testKeySet(t, "verify-test-passphrase")
	defer ks.Zero()

	store := NewStore(gitDir, bareRemote, DefaultVaultBranch)
	if _, err := store.PushRefs(gitDir, ks, rec, []PushSpec{{Src: "refs/heads/main", Dst: "refs/heads/main"}}); err != nil {
		t.Fatal(err)
	}

	snap, err := store.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyQuick(snap, ks); err != nil {
		t.Fatalf("VerifyQuick: %v", err)
	}
	fullRep, err := store.VerifyFull(snap, ks, nil)
	if err != nil {
		t.Fatalf("VerifyFull: %v", err)
	}
	if fullRep.ObjectCount != 3 || fullRep.ReachableObjects != 3 || fullRep.OrphanObjects != 0 {
		t.Fatalf("unexpected full report: %+v", fullRep)
	}

	// Delete the blob object (not the commit ref target) from remote tree:
	// VerifyQuick still passes (ref commit exists), VerifyFull MUST fail on broken graph!
	blobOID, err := gitexec.RevParse(gitDir, "HEAD:file.txt")
	if err != nil {
		t.Fatal(err)
	}
	blobPath := ObjectPath(OpaqueObjectID(ks, blobOID))
	if _, err := gitexec.FastImportCommit(bareRemote, DefaultVaultBranch, snap.TipOID, nil, []string{blobPath}); err != nil {
		t.Fatal(err)
	}
	snapMissingBlob, err := store.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyQuick(snapMissingBlob, ks); err != nil {
		t.Fatalf("expected VerifyQuick to only check ref heads, got %v", err)
	}
	if _, err := store.VerifyFull(snapMissingBlob, ks, nil); err == nil || !strings.Contains(err.Error(), "missing referenced object") {
		t.Fatalf("expected VerifyFull to fail on missing referenced blob, got %v", err)
	}
}

func TestRecoverySlotLifecycle(t *testing.T) {
	ks, params, _ := testKeySet(t, "recovery-slot-pass")
	defer ks.Zero()

	mk, err := crypto.DeriveMasterKey([]byte("recovery-slot-pass"), params)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(mk)

	hdr, err := NewHeader(ks, params)
	if err != nil {
		t.Fatal(err)
	}

	rk1, err := crypto.GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	rk2, err := crypto.GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}

	if err := hdr.SetRecoverySlot(rk1, mk); err != nil {
		t.Fatalf("SetRecoverySlot: %v", err)
	}
	raw, err := hdr.MarshalJSONBytes()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseHeader(raw)
	if err != nil {
		t.Fatal(err)
	}

	recovered, err := parsed.RecoverMasterKey(rk1)
	if err != nil {
		t.Fatalf("RecoverMasterKey: %v", err)
	}
	if !bytes.Equal(recovered, mk) {
		t.Fatal("recovered master key mismatch")
	}
	if _, err := parsed.RecoverMasterKey(rk2); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("expected ErrWrongKey for wrong recovery key, got %v", err)
	}

	parsed.ClearRecoverySlot()
	if _, err := parsed.RecoverMasterKey(rk1); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("expected ErrWrongKey after ClearRecoverySlot, got %v", err)
	}
}

func TestStoreParallelVerifyAndRekey(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping parallel verify/rekey integration test in -short mode")
	}

	tmp := t.TempDir()
	localDir := filepath.Join(tmp, "repo")
	bareRemote := filepath.Join(tmp, "remote.git")
	if err := gitexec.InitRepo(localDir, "sha1", "main", false); err != nil {
		t.Fatal(err)
	}
	if err := gitexec.InitRepo(bareRemote, "sha1", "main", true); err != nil {
		t.Fatal(err)
	}

	runCmd(t, localDir, "config", "user.name", "Alice")
	runCmd(t, localDir, "config", "user.email", "alice@example.com")

	// Create 30 files across 3 subdirectories and multiple commits so worker pools run concurrently.
	for i := 0; i < 30; i++ {
		subDir := filepath.Join(localDir, fmt.Sprintf("pkg%d", i%3))
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			t.Fatal(err)
		}
		filePath := filepath.Join(subDir, fmt.Sprintf("file_%02d.txt", i))
		if err := os.WriteFile(filePath, []byte(fmt.Sprintf("confidential-payload-%02d", i)), 0o644); err != nil {
			t.Fatal(err)
		}
		if i == 14 || i == 29 {
			runCmd(t, localDir, "add", ".")
			runCmd(t, localDir, "commit", "-m", fmt.Sprintf("Batch commit %d", i))
		}
	}

	gitDir, err := gitexec.GitDir(localDir)
	if err != nil {
		t.Fatal(err)
	}
	ks1, _, rec1 := testKeySetWithSalt(t, "parallel-key-one", 0x51)
	defer ks1.Zero()
	ks2, params2, _ := testKeySetWithSalt(t, "parallel-key-two", 0x52)
	defer ks2.Zero()

	store := NewStore(gitDir, bareRemote, DefaultVaultBranch)
	if _, err := store.PushRefs(gitDir, ks1, rec1, []PushSpec{{Src: "refs/heads/main", Dst: "refs/heads/main"}}); err != nil {
		t.Fatalf("PushRefs: %v", err)
	}

	snap1, err := store.Sync()
	if err != nil {
		t.Fatal(err)
	}
	lastDone := 0
	vRep, err := store.VerifyFull(snap1, ks1, func(done, total int) {
		if done != lastDone+1 || done > total {
			t.Fatalf("expected strictly monotonic progress, got done=%d last=%d total=%d", done, lastDone, total)
		}
		lastDone = done
	})
	if err != nil {
		t.Fatalf("VerifyFull parallel: %v", err)
	}
	if lastDone != vRep.ObjectCount || vRep.ReachableObjects != vRep.ObjectCount {
		t.Fatalf("unexpected VerifyReport: %+v lastDone=%d", vRep, lastDone)
	}

	lastRekey := 0
	rRep, err := store.Rekey(ks1, ks2, params2, RekeyOptions{
		Progress: func(done, total int) {
			if done != lastRekey+1 || done > total {
				t.Fatalf("expected strictly monotonic rekey progress, got done=%d last=%d total=%d", done, lastRekey, total)
			}
			lastRekey = done
		},
	})
	if err != nil {
		t.Fatalf("Rekey parallel: %v", err)
	}
	if lastRekey != vRep.ObjectCount || rRep.ObjectCount != vRep.ObjectCount {
		t.Fatalf("unexpected RekeyReport: %+v lastRekey=%d", rRep, lastRekey)
	}

	snap2, err := store.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadState(snap2, ks1); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("expected old key to fail after parallel rekey, got %v", err)
	}
	if vRep2, err := store.VerifyFull(snap2, ks2, nil); err != nil || vRep2.ObjectCount != vRep.ObjectCount {
		t.Fatalf("VerifyFull after parallel rekey failed: %+v err=%v", vRep2, err)
	}

	// Corrupt 1 encrypted object out of 30+ and verify parallel cancellation works cleanly.
	var targetPath string
	for p := range snap2.Tree {
		if strings.HasPrefix(p, "objects/") {
			targetPath = p
			break
		}
	}
	origBytes, err := gitexecLsBlob(t, bareRemote, snap2.Tree[targetPath])
	if err != nil {
		t.Fatal(err)
	}
	corrupted := append([]byte(nil), origBytes...)
	corrupted[len(corrupted)-1] ^= 0xff
	if _, err := gitexec.FastImportCommit(bareRemote, DefaultVaultBranch, snap2.TipOID, []gitexec.FastImportFile{
		{Path: targetPath, Data: corrupted},
	}, nil); err != nil {
		t.Fatal(err)
	}
	snapCorrupted, err := store.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyFull(snapCorrupted, ks2, nil); err == nil {
		t.Fatal("expected parallel VerifyFull to fail on corrupted object")
	}
}

func TestStoreHealsShadowWithFailedPushCommitAgainstSHA256Remote(t *testing.T) {
	tmp := t.TempDir()
	localDir := filepath.Join(tmp, "repo")
	bareRemote := filepath.Join(tmp, "remote-sha256.git")

	if err := gitexec.InitRepo(localDir, "sha1", "main", false); err != nil {
		t.Fatal(err)
	}
	if err := gitexec.InitRepo(bareRemote, "sha256", "main", true); err != nil {
		t.Fatal(err)
	}

	runCmd(t, localDir, "config", "user.name", "Alice")
	runCmd(t, localDir, "config", "user.email", "alice@example.com")
	if err := os.WriteFile(filepath.Join(localDir, "data.txt"), []byte("hello sha256\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runCmd(t, localDir, "add", ".")
	runCmd(t, localDir, "commit", "-m", "Initial")

	gitDir, err := gitexec.GitDir(localDir)
	if err != nil {
		t.Fatal(err)
	}
	ks, _, rec := testKeySet(t, "heal-shadow-secret")
	defer ks.Zero()

	store := NewStore(gitDir, bareRemote, DefaultVaultBranch)
	// Pre-populate a sha1 shadow with an unpushed commit on refs/heads/main (exact state after failed push).
	if err := gitexec.InitRepo(store.ShadowDir, "sha1", DefaultVaultBranch, true); err != nil {
		t.Fatal(err)
	}
	if _, err := gitexec.FastImportCommit(store.ShadowDir, DefaultVaultBranch, "", []gitexec.FastImportFile{
		{Path: "vault.json", Data: []byte(`{"version":1}`)},
	}, nil); err != nil {
		t.Fatal(err)
	}

	results, err := store.PushRefs(gitDir, ks, rec, []PushSpec{
		{Src: "refs/heads/main", Dst: "refs/heads/main"},
	})
	if err != nil {
		t.Fatalf("PushRefs failed to heal sha1 shadow: %v", err)
	}
	if len(results) != 1 || !results[0].OK {
		t.Fatalf("unexpected push results: %+v", results)
	}
	if gotFmt, err := gitexec.ObjectFormat(store.ShadowDir); err != nil || gotFmt != "sha256" {
		t.Fatalf("shadow format = %q (err=%v), want sha256", gotFmt, err)
	}
}

func TestStorePushSnapshotReuseStaleLocksAndParallelFetch(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping vault parallel push/fetch integration test in -short mode")
	}

	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			tmp := t.TempDir()
			localA := filepath.Join(tmp, "repoA")
			bareRemote := filepath.Join(tmp, "remote.git")
			localB := filepath.Join(tmp, "repoB")

			if err := gitexec.InitRepo(localA, format, "main", false); err != nil {
				t.Fatal(err)
			}
			if err := gitexec.InitRepo(bareRemote, format, "main", true); err != nil {
				t.Fatal(err)
			}
			if err := gitexec.InitRepo(localB, format, "main", false); err != nil {
				t.Fatal(err)
			}

			runCmd(t, localA, "config", "user.name", "Alice")
			runCmd(t, localA, "config", "user.email", "alice@example.com")
			if err := os.WriteFile(filepath.Join(localA, "seed.txt"), []byte("seed\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			runCmd(t, localA, "add", ".")
			runCmd(t, localA, "commit", "-m", "Seed commit")

			gitDirA, err := gitexec.GitDir(localA)
			if err != nil {
				t.Fatal(err)
			}
			gitDirB, err := gitexec.GitDir(localB)
			if err != nil {
				t.Fatal(err)
			}

			ks, _, rec := testKeySet(t, "parallel-vault-secret-"+format)
			defer ks.Zero()

			storeA := NewStore(gitDirA, bareRemote, DefaultVaultBranch)
			if _, err := storeA.PushRefs(gitDirA, ks, rec, []PushSpec{
				{Src: "refs/heads/main", Dst: "refs/heads/main"},
			}); err != nil {
				t.Fatalf("initial PushRefs: %v", err)
			}

			// Create 60 files in a second commit to exercise parallel streaming push.
			for i := 0; i < 60; i++ {
				dir := filepath.Join(localA, fmt.Sprintf("pkg%02d", i%6))
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file_%02d.txt", i)), []byte(fmt.Sprintf("payload-%d\n", i)), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			runCmd(t, localA, "add", ".")
			runCmd(t, localA, "commit", "-m", "Add 60 files")

			// Sync once and capture snapshot + state (mimicking Helper.handleList -> handlePushBatch).
			snap, err := storeA.Sync()
			if err != nil {
				t.Fatal(err)
			}
			state, err := storeA.LoadState(snap, ks)
			if err != nil {
				t.Fatal(err)
			}
			origMainOID := state.Refs["refs/heads/main"]

			// Plant stale lockfiles inside ShadowDir to verify automatic cleanup under shadow lock.
			if err := os.WriteFile(filepath.Join(storeA.ShadowDir, "HEAD.lock"), []byte("stale"), 0o600); err != nil {
				t.Fatal(err)
			}
			staleRefLockDir := filepath.Join(storeA.ShadowDir, "refs", "heads")
			if err := os.MkdirAll(staleRefLockDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(staleRefLockDir, DefaultVaultBranch+".lock"), []byte("stale"), 0o600); err != nil {
				t.Fatal(err)
			}

			var progressCount int
			var statusBuf bytes.Buffer
			results, err := storeA.PushRefsWithOptions(gitDirA, ks, rec, []PushSpec{
				{Src: "refs/heads/main", Dst: "refs/heads/main"},
			}, PushOptions{
				InitialSnapshot: snap,
				InitialState:    state,
				Progress: func(done, total int) {
					progressCount++
				},
				StatusWriter: &statusBuf,
			})
			if err != nil {
				t.Fatalf("PushRefsWithOptions with reused snapshot: %v", err)
			}
			if len(results) != 1 || !results[0].OK {
				t.Fatalf("unexpected push results: %+v", results)
			}
			if state.Refs["refs/heads/main"] != origMainOID {
				t.Fatalf("InitialState was mutated: got %s, want %s", state.Refs["refs/heads/main"], origMainOID)
			}
			if progressCount == 0 {
				t.Fatal("expected Progress callback to be invoked during streaming push")
			}
			if _, err := os.Stat(filepath.Join(storeA.ShadowDir, "HEAD.lock")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected stale HEAD.lock to be removed, err=%v", err)
			}
			if _, err := os.Stat(filepath.Join(staleRefLockDir, DefaultVaultBranch+".lock")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected stale ref lock to be removed, err=%v", err)
			}

			// Parallel FetchObjects into repoB + git fsck --full.
			storeB := NewStore(gitDirB, bareRemote, DefaultVaultBranch)
			snapB, err := storeB.Sync()
			if err != nil {
				t.Fatal(err)
			}
			stateB, err := storeB.LoadState(snapB, ks)
			if err != nil {
				t.Fatal(err)
			}
			wantOID := stateB.Refs["refs/heads/main"]
			fetched, err := storeB.FetchObjects(gitDirB, snapB, ks, stateB.ObjectFormat, []string{wantOID})
			if err != nil {
				t.Fatalf("FetchObjects: %v", err)
			}
			if fetched < 60 {
				t.Fatalf("expected >= 60 fetched objects, got %d", fetched)
			}
			runCmd(t, localB, "update-ref", "refs/heads/main", wantOID)
			runCmd(t, localB, "fsck", "--full")
		})
	}
}
