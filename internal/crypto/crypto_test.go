package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSealOpenRoundtrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		plaintext []byte
		aad       []byte
	}{
		{name: "empty", plaintext: []byte{}, aad: []byte("aad-empty")},
		{name: "small", plaintext: []byte("hello githidecrypt"), aad: []byte("aad-small")},
		{name: "nil-aad", plaintext: []byte("payload without aad"), aad: nil},
		{name: "one-megabyte", plaintext: bytes.Repeat([]byte("A"), 1<<20), aad: []byte("aad-1m")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, err := Seal(key, tc.plaintext, tc.aad)
			if err != nil {
				t.Fatalf("Seal failed: %v", err)
			}
			got, err := Open(key, env, tc.aad)
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("plaintext mismatch: got len=%d want len=%d", len(got), len(tc.plaintext))
			}
		})
	}
}

func TestSealUniqueNonces(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	msg := []byte("identical plaintext")
	env1, err := Seal(key, msg, []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	env2, err := Seal(key, msg, []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(env1[4:EnvelopeHeaderSize], env2[4:EnvelopeHeaderSize]) {
		t.Fatal("expected distinct nonces for repeated Seal calls")
	}
	if bytes.Equal(env1, env2) {
		t.Fatal("expected distinct ciphertexts for repeated Seal calls")
	}
}

func TestOpenRejectsTamperingAndWrongKey(t *testing.T) {
	key1 := bytes.Repeat([]byte{0x11}, 32)
	key2 := bytes.Repeat([]byte{0x22}, 32)
	aad := []byte("githidecrypt:test")
	env, err := Seal(key1, []byte("secret message"), aad)
	if err != nil {
		t.Fatal(err)
	}

	tamper := func(idx int) []byte {
		c := append([]byte(nil), env...)
		c[idx] ^= 0xff
		return c
	}

	cases := []struct {
		name    string
		key     []byte
		env     []byte
		aad     []byte
		wantErr error
	}{
		{name: "short-envelope", key: key1, env: []byte("GHC\x01short"), aad: aad, wantErr: ErrInvalidEnvelope},
		{name: "bad-magic", key: key1, env: tamper(0), aad: aad, wantErr: ErrInvalidEnvelope},
		{name: "bad-version", key: key1, env: tamper(3), aad: aad, wantErr: ErrInvalidEnvelope},
		{name: "tampered-nonce", key: key1, env: tamper(10), aad: aad, wantErr: ErrDecryptionFailed},
		{name: "tampered-ciphertext", key: key1, env: tamper(EnvelopeHeaderSize + 1), aad: aad, wantErr: ErrDecryptionFailed},
		{name: "tampered-tag", key: key1, env: tamper(len(env) - 1), aad: aad, wantErr: ErrDecryptionFailed},
		{name: "wrong-key", key: key2, env: env, aad: aad, wantErr: ErrDecryptionFailed},
		{name: "wrong-aad", key: key1, env: env, aad: []byte("other-aad"), wantErr: ErrDecryptionFailed},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Open(tc.key, tc.env, tc.aad)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Open error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestDeriveMasterKeyAndKeySet(t *testing.T) {
	params := Argon2Params{
		Salt:    bytes.Repeat([]byte{0xab}, 32),
		Time:    1,
		Memory:  16 * 1024,
		Threads: 1,
		KeyLen:  32,
	}

	mk1, err := DeriveMasterKey([]byte("correct-horse-battery-staple"), params)
	if err != nil {
		t.Fatalf("DeriveMasterKey failed: %v", err)
	}
	mk2, err := DeriveMasterKey([]byte("correct-horse-battery-staple"), params)
	if err != nil {
		t.Fatalf("DeriveMasterKey repeat failed: %v", err)
	}
	if !bytes.Equal(mk1, mk2) {
		t.Fatal("expected deterministic Argon2id output for identical inputs")
	}

	params2 := params
	params2.Salt = bytes.Repeat([]byte{0xcd}, 32)
	mk3, err := DeriveMasterKey([]byte("correct-horse-battery-staple"), params2)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(mk1, mk3) {
		t.Fatal("expected different Argon2id output with different salt")
	}

	// JSON roundtrip preserves Salt as hex.
	rawJSON, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Argon2Params
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.Salt, params.Salt) {
		t.Fatalf("JSON salt roundtrip mismatch")
	}

	ks, err := DeriveKeySet(mk1, params.Salt)
	if err != nil {
		t.Fatalf("DeriveKeySet failed: %v", err)
	}
	defer ks.Zero()

	subkeys := [][]byte{
		ks.KeyCheckKey,
		ks.ObjectEncKey,
		ks.ObjectIDKey,
		ks.RefsEncKey,
		ks.FuseFileKey,
		ks.FuseNameKey,
		ks.FuseNameNonceKey,
	}
	for i := range subkeys {
		if len(subkeys[i]) != 32 {
			t.Fatalf("subkey %d length = %d, want 32", i, len(subkeys[i]))
		}
		for j := i + 1; j < len(subkeys); j++ {
			if bytes.Equal(subkeys[i], subkeys[j]) {
				t.Fatalf("subkeys %d and %d collided", i, j)
			}
		}
	}

	if _, err := DeriveMasterKey(nil, params); !errors.Is(err, ErrEmptySecret) {
		t.Fatalf("expected ErrEmptySecret, got %v", err)
	}
	badParams := params
	badParams.Salt = []byte("short")
	if _, err := DeriveMasterKey([]byte("secret"), badParams); !errors.Is(err, ErrInvalidKDFParams) {
		t.Fatalf("expected ErrInvalidKDFParams, got %v", err)
	}
}

func TestReadSecret(t *testing.T) {
	dir := t.TempDir()

	passLF := filepath.Join(dir, "pass_lf.txt")
	if err := os.WriteFile(passLF, []byte("my-very-strong-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	passCRLF := filepath.Join(dir, "pass_crlf.txt")
	if err := os.WriteFile(passCRLF, []byte("my-very-strong-passphrase\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	validKey := filepath.Join(dir, "valid.key")
	if err := GenerateKeyFile(validKey, false); err != nil {
		t.Fatal(err)
	}
	shortKey := filepath.Join(dir, "short.key")
	if err := os.WriteFile(shortKey, []byte("too-short"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("password-file-lf", func(t *testing.T) {
		got, err := ReadSecret(KeySource{PasswordFile: passLF})
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "my-very-strong-passphrase" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("password-file-crlf", func(t *testing.T) {
		got, err := ReadSecret(KeySource{PasswordFile: passCRLF})
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "my-very-strong-passphrase" {
			t.Fatalf("got %q", got)
		}
	})

	t.Run("key-file-valid", func(t *testing.T) {
		got, err := ReadSecret(KeySource{KeyFile: validKey})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 32 {
			t.Fatalf("got len %d, want 32", len(got))
		}
	})

	t.Run("key-file-too-short", func(t *testing.T) {
		if _, err := ReadSecret(KeySource{KeyFile: shortKey}); err == nil {
			t.Fatal("expected error for short key file")
		}
	})

	t.Run("mutually-exclusive", func(t *testing.T) {
		if _, err := ReadSecret(KeySource{PasswordFile: passLF, KeyFile: validKey}); !errors.Is(err, ErrConflictingKeySources) {
			t.Fatalf("got %v, want ErrConflictingKeySources", err)
		}
	})

	t.Run("env-fallback", func(t *testing.T) {
		t.Setenv(EnvPassphrase, "env-secret-value")
		got, err := ReadSecret(KeySource{})
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "env-secret-value" {
			t.Fatalf("got %q", got)
		}
	})
}

func TestLocalKeyLifecycleAndKeygen(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	if err := GenerateKeyFile(keyPath, false); err != nil {
		t.Fatalf("GenerateKeyFile failed: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 32 {
		t.Fatalf("key size = %d, want 32", info.Size())
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o, want 0600", info.Mode().Perm())
	}
	if err := GenerateKeyFile(keyPath, false); err == nil {
		t.Fatal("expected overwrite refusal without force")
	}
	if err := GenerateKeyFile(keyPath, true); err != nil {
		t.Fatalf("expected overwrite with force to succeed: %v", err)
	}

	gitDir := filepath.Join(dir, ".git")
	params, err := DefaultArgon2Params()
	if err != nil {
		t.Fatal(err)
	}
	mk := bytes.Repeat([]byte{0x5a}, 32)
	rec, err := NewLocalKeyRecord(mk, params, "dGVzdA==")
	if err != nil {
		t.Fatal(err)
	}

	if err := SaveLocalKey(gitDir, "origin", rec); err != nil {
		t.Fatalf("SaveLocalKey failed: %v", err)
	}
	savedPath := LocalKeyPath(gitDir, "origin")
	savedInfo, err := os.Stat(savedPath)
	if err != nil {
		t.Fatal(err)
	}
	if savedInfo.Mode().Perm() != 0o600 {
		t.Fatalf("saved local key perm = %o, want 0600", savedInfo.Mode().Perm())
	}

	loaded, err := LoadLocalKey(gitDir, "origin")
	if err != nil {
		t.Fatalf("LoadLocalKey failed: %v", err)
	}
	loadedMK, err := loaded.MasterKeyBytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loadedMK, mk) {
		t.Fatal("loaded master key mismatch")
	}

	if err := DeleteLocalKey(gitDir, "origin"); err != nil {
		t.Fatalf("DeleteLocalKey failed: %v", err)
	}
	if _, err := LoadLocalKey(gitDir, "origin"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist after DeleteLocalKey, got %v", err)
	}
}
