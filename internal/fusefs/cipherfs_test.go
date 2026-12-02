package fusefs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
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
