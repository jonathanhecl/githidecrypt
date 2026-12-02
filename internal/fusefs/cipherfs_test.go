package fusefs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/vault"
)

func testFuseKeySet(t *testing.T, secret string) (*crypto.KeySet, crypto.Argon2Params) {
	t.Helper()
	params := crypto.Argon2Params{
		Salt:    bytes.Repeat([]byte{0x33}, 32),
		Time:    1,
		Memory:  16 * 1024,
		Threads: 1,
		KeyLen:  32,
	}
	mk, err := crypto.DeriveMasterKey([]byte(secret), params)
	if err != nil {
		t.Fatal(err)
	}
	defer crypto.ZeroBytes(mk)
	ks, err := crypto.DeriveKeySet(mk, params.Salt)
	if err != nil {
		t.Fatal(err)
	}
	return ks, params
}

func TestInitAndHeaderVerification(t *testing.T) {
	cipherDir := filepath.Join(t.TempDir(), "cipher")
	ks1, params := testFuseKeySet(t, "fuse-correct-passphrase")
	defer ks1.Zero()
	ks2, _ := testFuseKeySet(t, "fuse-wrong-passphrase")
	defer ks2.Zero()

	if err := InitCipherDir(cipherDir, ks1, params); err != nil {
		t.Fatalf("InitCipherDir: %v", err)
	}
	hdr, err := LoadFuseHeader(cipherDir)
	if err != nil {
		t.Fatalf("LoadFuseHeader: %v", err)
	}
	if err := hdr.VerifyKey(ks1); err != nil {
		t.Fatalf("VerifyKey valid failed: %v", err)
	}
	if err := hdr.VerifyKey(ks2); !errors.Is(err, vault.ErrWrongKey) {
		t.Fatalf("VerifyKey wrong got %v, want ErrWrongKey", err)
	}
}

func TestCipherFSReadWriteTruncateAndTamper(t *testing.T) {
	cipherDir := filepath.Join(t.TempDir(), "cipher")
	ks, params := testFuseKeySet(t, "fuse-block-encryption-test")
	defer ks.Zero()

	if err := InitCipherDir(cipherDir, ks, params); err != nil {
		t.Fatal(err)
	}
	cfs, err := NewCipherFS(cipherDir, ks)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		size int
	}{
		{name: "small", size: 37},
		{name: "exact-block", size: PlainBlockSize},
		{name: "multi-block-20k", size: 20 * 1024},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rel := tc.name + ".bin"
			if err := cfs.CreateFile(rel, 0o644); err != nil {
				t.Fatal(err)
			}
			payload := make([]byte, tc.size)
			for i := range payload {
				payload[i] = byte((i*31 + 7) & 0xff)
			}
			n, err := cfs.WriteAt(rel, payload, 0)
			if err != nil || n != tc.size {
				t.Fatalf("WriteAt n=%d err=%v", n, err)
			}
			info, err := cfs.Stat(rel)
			if err != nil || info.Size != int64(tc.size) {
				t.Fatalf("Stat size=%d err=%v", info.Size, err)
			}

			got := make([]byte, tc.size)
			rn, err := cfs.ReadAt(rel, got, 0)
			if err != nil && !errors.Is(err, io.EOF) {
				t.Fatalf("ReadAt err=%v", err)
			}
			if rn != tc.size || !bytes.Equal(got, payload) {
				t.Fatalf("roundtrip mismatch rn=%d", rn)
			}
		})
	}

	t.Run("random-access-mid-file-write", func(t *testing.T) {
		rel := "random.dat"
		if err := cfs.CreateFile(rel, 0o644); err != nil {
			t.Fatal(err)
		}
		orig := bytes.Repeat([]byte("A"), 10000)
		if _, err := cfs.WriteAt(rel, orig, 0); err != nil {
			t.Fatal(err)
		}
		patch := []byte("PATCH_ACROSS_BLOCK_BOUNDARY")
		off := int64(PlainBlockSize - 10)
		if _, err := cfs.WriteAt(rel, patch, off); err != nil {
			t.Fatal(err)
		}
		expected := append([]byte(nil), orig...)
		copy(expected[off:], patch)

		got := make([]byte, len(expected))
		if _, err := cfs.ReadAt(rel, got, 0); err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		if !bytes.Equal(got, expected) {
			t.Fatal("mid-file overwrite mismatch")
		}
	})

	t.Run("truncate-shrink-grow-zero", func(t *testing.T) {
		rel := "trunc.dat"
		if err := cfs.CreateFile(rel, 0o644); err != nil {
			t.Fatal(err)
		}
		data := bytes.Repeat([]byte("Z"), 9000)
		if _, err := cfs.WriteAt(rel, data, 0); err != nil {
			t.Fatal(err)
		}

		// Shrink to mid-block.
		if err := cfs.Truncate(rel, 5000); err != nil {
			t.Fatal(err)
		}
		st, err := cfs.Stat(rel)
		if err != nil || st.Size != 5000 {
			t.Fatalf("after shrink mid-block: size=%d err=%v", st.Size, err)
		}

		// Shrink to exact block boundary.
		if err := cfs.Truncate(rel, PlainBlockSize); err != nil {
			t.Fatal(err)
		}
		st, err = cfs.Stat(rel)
		if err != nil || st.Size != PlainBlockSize {
			t.Fatalf("after shrink block boundary: size=%d err=%v", st.Size, err)
		}

		// Grow and verify zero-fill.
		if err := cfs.Truncate(rel, 6000); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 6000)
		if _, err := cfs.ReadAt(rel, got, 0); err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		if !bytes.Equal(got[:PlainBlockSize], data[:PlainBlockSize]) {
			t.Fatal("existing prefix corrupted after grow")
		}
		if !bytes.Equal(got[PlainBlockSize:], make([]byte, 6000-PlainBlockSize)) {
			t.Fatal("expected zero-fill in extended region")
		}

		// Shrink to 0.
		if err := cfs.Truncate(rel, 0); err != nil {
			t.Fatal(err)
		}
		st, err = cfs.Stat(rel)
		if err != nil || st.Size != 0 {
			t.Fatalf("after shrink to 0: size=%d err=%v", st.Size, err)
		}
	})

	t.Run("tamper-and-block-swap-detection", func(t *testing.T) {
		rel := "tamper.bin"
		if err := cfs.CreateFile(rel, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := cfs.WriteAt(rel, bytes.Repeat([]byte("S"), 9000), 0); err != nil {
			t.Fatal(err)
		}
		cipherPath, _, err := cfs.ResolveCipherPath(rel)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(cipherPath)
		if err != nil {
			t.Fatal(err)
		}

		// Swap block 0 and block 1 ciphertexts: AAD binds blockIndex, so ReadAt MUST fail.
		swapped := append([]byte(nil), raw...)
		b0 := swapped[FileHeaderSize : FileHeaderSize+CipherBlockSize]
		b1 := swapped[FileHeaderSize+CipherBlockSize : FileHeaderSize+2*CipherBlockSize]
		tmpBlock := append([]byte(nil), b0...)
		copy(b0, b1)
		copy(b1, tmpBlock)
		if err := os.WriteFile(cipherPath, swapped, 0o644); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 100)
		if _, err := cfs.ReadAt(rel, buf, 0); err == nil {
			t.Fatal("expected block-swap to fail AEAD authentication")
		}

		// Restore and flip 1 bit in block 0.
		flipped := append([]byte(nil), raw...)
		flipped[FileHeaderSize+30] ^= 0x01
		if err := os.WriteFile(cipherPath, flipped, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := cfs.ReadAt(rel, buf, 0); err == nil {
			t.Fatal("expected 1-bit flip to fail AEAD authentication")
		}
	})
}

func TestCipherFSDirectoriesNamesLinksAndOpacity(t *testing.T) {
	cipherDir := filepath.Join(t.TempDir(), "cipher")
	ks, params := testFuseKeySet(t, "fuse-dir-test-secret")
	defer ks.Zero()

	if err := InitCipherDir(cipherDir, ks, params); err != nil {
		t.Fatal(err)
	}
	cfs, err := NewCipherFS(cipherDir, ks)
	if err != nil {
		t.Fatal(err)
	}

	// Same filename in two subdirectories must have different encrypted disk names due to unique DirIVs.
	if err := cfs.Mkdir("dirA", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := cfs.Mkdir("dirB", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := cfs.CreateFile("dirA/secret-plan.txt", 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cfs.CreateFile("dirB/secret-plan.txt", 0o644); err != nil {
		t.Fatal(err)
	}
	pathA, _, err := cfs.ResolveCipherPath("dirA/secret-plan.txt")
	if err != nil {
		t.Fatal(err)
	}
	pathB, _, err := cfs.ResolveCipherPath("dirB/secret-plan.txt")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(pathA) == filepath.Base(pathB) {
		t.Fatalf("expected distinct cipher names across directories, both got %q", filepath.Base(pathA))
	}

	// Long filename (>140 chars) via sidecar.
	longName := strings.Repeat("confidential_", 15) + ".txt"
	if err := cfs.CreateFile("dirA/"+longName, 0o644); err != nil {
		t.Fatalf("CreateFile long name: %v", err)
	}
	if _, err := cfs.WriteAt("dirA/"+longName, []byte("long-file-body"), 0); err != nil {
		t.Fatal(err)
	}

	// ReadDir hides internal files and returns decrypted names.
	rootEntries, err := cfs.ReadDir("")
	if err != nil {
		t.Fatal(err)
	}
	if len(rootEntries) != 2 || rootEntries[0].Name != "dirA" || rootEntries[1].Name != "dirB" {
		t.Fatalf("unexpected root ReadDir: %+v", rootEntries)
	}
	dirAEntries, err := cfs.ReadDir("dirA")
	if err != nil {
		t.Fatal(err)
	}
	if len(dirAEntries) != 2 || dirAEntries[0].Name != longName || dirAEntries[1].Name != "secret-plan.txt" {
		t.Fatalf("unexpected dirA ReadDir: %+v", dirAEntries)
	}

	// Cross-directory atomic Rename overwriting existing target (like .git/index.lock -> .git/index).
	if _, err := cfs.WriteAt("dirA/secret-plan.txt", []byte("new-version"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := cfs.WriteAt("dirB/secret-plan.txt", []byte("old-version"), 0); err != nil {
		t.Fatal(err)
	}
	if err := cfs.Rename("dirA/secret-plan.txt", "dirB/secret-plan.txt"); err != nil {
		t.Fatalf("Rename overwrite: %v", err)
	}
	got := make([]byte, len("new-version"))
	if _, err := cfs.ReadAt("dirB/secret-plan.txt", got, 0); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if string(got) != "new-version" {
		t.Fatalf("renamed file content = %q", string(got))
	}

	// Symlink / Readlink (encrypted target).
	if err := cfs.Symlink("../dirB/secret-plan.txt", "dirA/alias"); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	target, err := cfs.Readlink("dirA/alias")
	if err != nil || target != "../dirB/secret-plan.txt" {
		t.Fatalf("Readlink got %q err=%v", target, err)
	}
	cipherLinkPath, _, err := cfs.ResolveCipherPath("dirA/alias")
	if err != nil {
		t.Fatal(err)
	}
	rawLink, err := os.Readlink(cipherLinkPath)
	if err != nil || strings.Contains(rawLink, "secret-plan") {
		t.Fatalf("raw symlink leaked plaintext target: %q", rawLink)
	}

	// Hard Link & Chmod.
	if err := cfs.Link("dirB/secret-plan.txt", "dirA/hardlink.txt"); err != nil {
		t.Fatalf("Link: %v", err)
	}
	if err := cfs.Chmod("dirA/hardlink.txt", 0o750); err != nil {
		t.Fatalf("Chmod: %v", err)
	}

	// Rmdir rejects non-empty, succeeds after cleaning entries.
	if err := cfs.Rmdir("dirA"); err == nil {
		t.Fatal("expected Rmdir on non-empty dirA to fail")
	}
	for _, p := range []string{"dirA/" + longName, "dirA/alias", "dirA/hardlink.txt"} {
		if err := cfs.Unlink(p); err != nil {
			t.Fatalf("Unlink %s: %v", p, err)
		}
	}
	if err := cfs.Rmdir("dirA"); err != nil {
		t.Fatalf("Rmdir empty dirA: %v", err)
	}

	// Opacity audit on cipherDir: zero plaintext filenames or contents on disk.
	err = filepath.Walk(cipherDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if strings.Contains(path, "secret-plan") || strings.Contains(path, "confidential") || strings.Contains(path, "hardlink") {
			t.Fatalf("backing path leaked plaintext name: %s", path)
		}
		if !info.IsDir() && info.Mode().IsRegular() {
			b, readErr := os.ReadFile(path)
			if readErr == nil {
				if bytes.Contains(b, []byte("new-version")) || bytes.Contains(b, []byte("long-file-body")) || bytes.Contains(b, []byte("secret-plan")) {
					t.Fatalf("backing file %s leaked plaintext content", path)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCipherFSOpenFilePOSIXFlagsAndHandles(t *testing.T) {
	cipherDir := filepath.Join(t.TempDir(), "cipher")
	ks, params := testFuseKeySet(t, "fuse-posix-openfile-secret")
	defer ks.Zero()

	if err := InitCipherDir(cipherDir, ks, params); err != nil {
		t.Fatal(err)
	}
	cfs, err := NewCipherFS(cipherDir, ks)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("O_EXCL-atomic-lockfile", func(t *testing.T) {
		cf, err := cfs.OpenFile(".git/index.lock", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		// Parent .git doesn't exist yet -> must fail with ErrNotExist.
		if err == nil {
			_ = cf.Close()
			t.Fatal("expected OpenFile without parent dir to fail")
		}
		if err := cfs.Mkdir(".git", 0o755); err != nil {
			t.Fatal(err)
		}

		cf, err = cfs.OpenFile(".git/index.lock", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatalf("first O_CREATE|O_EXCL: %v", err)
		}
		if _, err := cf.WriteAt([]byte("lock-holder"), 0); err != nil {
			t.Fatal(err)
		}
		if err := cf.Close(); err != nil {
			t.Fatal(err)
		}
		// Double close must be a safe no-op.
		if err := cf.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}

		// Second O_CREATE|O_EXCL must fail with os.ErrExist without clobbering existing data.
		if cf2, err := cfs.OpenFile(".git/index.lock", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); !errors.Is(err, os.ErrExist) {
			if cf2 != nil {
				_ = cf2.Close()
			}
			t.Fatalf("expected ErrExist on second O_CREATE|O_EXCL, got %v", err)
		}
		buf := make([]byte, len("lock-holder"))
		if _, err := cfs.ReadAt(".git/index.lock", buf, 0); err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		if string(buf) != "lock-holder" {
			t.Fatalf("existing lockfile content clobbered: %q", string(buf))
		}
	})

	t.Run("O_WRONLY-0444-loose-object-pattern", func(t *testing.T) {
		cf, err := cfs.OpenFile("loose.obj", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o444)
		if err != nil {
			t.Fatalf("OpenFile 0444 O_WRONLY|O_CREATE|O_EXCL: %v", err)
		}
		payload := bytes.Repeat([]byte{0xab}, PlainBlockSize+123)
		if _, err := cf.WriteAt(payload, 0); err != nil {
			_ = cf.Close()
			t.Fatalf("WriteAt on 0444 handle: %v", err)
		}
		if err := cf.Sync(); err != nil {
			_ = cf.Close()
			t.Fatal(err)
		}
		if err := cf.Close(); err != nil {
			t.Fatal(err)
		}

		got := make([]byte, len(payload))
		if _, err := cfs.ReadAt("loose.obj", got, 0); err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("0444 loose object content mismatch")
		}
	})

	t.Run("O_APPEND-and-full-block-fast-path", func(t *testing.T) {
		cf, err := cfs.OpenFile("append.dat", os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		initial := bytes.Repeat([]byte("X"), PlainBlockSize*2+50)
		if _, err := cf.WriteAt(initial, 0); err != nil {
			_ = cf.Close()
			t.Fatal(err)
		}
		// Full-block overwrite on block 0 + trailing partial overwrite reaching past block 2?
		// Test partial overwrite inside block 0 preserving bytes after it.
		if _, err := cf.WriteAt([]byte("MIDDLE"), 100); err != nil {
			_ = cf.Close()
			t.Fatal(err)
		}
		if err := cf.Close(); err != nil {
			t.Fatal(err)
		}

		cfApp, err := cfs.OpenFile("append.dat", os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cfApp.WriteAt([]byte("-TAIL"), 0); err != nil {
			_ = cfApp.Close()
			t.Fatal(err)
		}
		if err := cfApp.Close(); err != nil {
			t.Fatal(err)
		}

		want := append([]byte(nil), initial...)
		copy(want[100:], "MIDDLE")
		want = append(want, []byte("-TAIL")...)
		got := make([]byte, len(want))
		if _, err := cfs.ReadAt("append.dat", got, 0); err != nil && !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("append / block overwrite mismatch")
		}
	})

	t.Run("unlinked-and-renamed-open-handle-and-noreplace", func(t *testing.T) {
		cf, err := cfs.OpenFile("ephemeral.txt", os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer cf.Close()
		if _, err := cf.WriteAt([]byte("initial"), 0); err != nil {
			t.Fatal(err)
		}

		// Rename while open.
		if err := cfs.Rename("ephemeral.txt", "renamed.txt"); err != nil {
			t.Fatal(err)
		}
		// Create another file to verify RenameWithFlags(..., noReplace=true).
		if err := cfs.CreateFile("existing.txt", 0o644); err != nil {
			t.Fatal(err)
		}
		if err := cfs.RenameWithFlags("renamed.txt", "existing.txt", true); !errors.Is(err, os.ErrExist) {
			t.Fatalf("expected ErrExist for noReplace rename, got %v", err)
		}

		// Unlink while open: open handle must still work.
		if err := cfs.Unlink("renamed.txt"); err != nil {
			t.Fatal(err)
		}
		if _, err := cf.WriteAt([]byte("-after-unlink"), int64(len("initial"))); err != nil {
			t.Fatalf("WriteAt on unlinked open handle: %v", err)
		}
		buf := make([]byte, len("initial-after-unlink"))
		n, err := cf.ReadAt(buf, 0)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("ReadAt on unlinked open handle: %v", err)
		}
		if string(buf[:n]) != "initial-after-unlink" {
			t.Fatalf("unlinked handle read = %q", string(buf[:n]))
		}
	})

	t.Run("concurrent-inode-locks-drain-cleanly", func(t *testing.T) {
		if err := cfs.CreateFile("shared.bin", 0o644); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				cf, err := cfs.OpenFile("shared.bin", os.O_RDWR, 0)
				if err != nil {
					t.Errorf("worker %d OpenFile: %v", id, err)
					return
				}
				defer cf.Close()
				msg := []byte{byte('A' + id), byte('a' + id)}
				if _, err := cf.WriteAt(msg, int64(id*1024)); err != nil {
					t.Errorf("worker %d WriteAt: %v", id, err)
				}
			}(i)
		}
		wg.Wait()

		cfs.locksMu.Lock()
		remaining := len(cfs.inodeLocks)
		cfs.locksMu.Unlock()
		if remaining != 0 {
			t.Fatalf("expected inodeLocks map to drain to 0 after closes, got %d", remaining)
		}
	})
}
