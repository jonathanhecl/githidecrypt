package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

	t.Run("password-file-and-key-file-combined", func(t *testing.T) {
		got, err := ReadSecret(KeySource{PasswordFile: passLF, KeyFile: validKey})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 32 {
			t.Fatalf("got combined secret len %d, want 32", len(got))
		}
		passOnly, err := ReadSecret(KeySource{PasswordFile: passLF})
		if err != nil {
			t.Fatal(err)
		}
		keyOnly, err := ReadSecret(KeySource{KeyFile: validKey})
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(got, passOnly) || bytes.Equal(got, keyOnly) {
			t.Fatal("combined secret must differ from password-only and key-only secrets")
		}
		got2, err := ReadSecret(KeySource{PasswordFile: passCRLF, KeyFile: validKey})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, got2) {
			t.Fatal("combined secret must be deterministic across identical password/key inputs")
		}
	})

	t.Run("interactive-password-and-key-file-combined", func(t *testing.T) {
		want, err := ReadSecret(KeySource{PasswordFile: passLF, KeyFile: validKey})
		if err != nil {
			t.Fatal(err)
		}
		called := false
		got, err := ReadSecret(KeySource{
			KeyFile:     validKey,
			AskPassword: true,
			ReadPasswordFunc: func(prompt string, confirm bool, minLen int) ([]byte, error) {
				called = true
				return []byte("my-very-strong-passphrase"), nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !called {
			t.Fatal("expected ReadPasswordFunc to be called")
		}
		if !bytes.Equal(got, want) {
			t.Fatal("interactive --password + --key-file must produce the exact same secret as --password-file + --key-file")
		}
	})

	t.Run("conflicting-password-sources", func(t *testing.T) {
		if _, err := ReadSecret(KeySource{PasswordFile: passLF, AskPassword: true}); !errors.Is(err, ErrConflictingKeySources) {
			t.Fatalf("got %v, want ErrConflictingKeySources", err)
		}
	})

	t.Run("keyfile-validated-before-prompt", func(t *testing.T) {
		called := false
		_, err := ReadSecret(KeySource{
			KeyFile:     shortKey,
			AskPassword: true,
			ReadPasswordFunc: func(prompt string, confirm bool, minLen int) ([]byte, error) {
				called = true
				return []byte("my-very-strong-passphrase"), nil
			},
		})
		if err == nil {
			t.Fatal("expected error for short key file")
		}
		if called {
			t.Fatal("expected key file validation to fail before prompting for password")
		}
	})

	t.Run("env-combined-keyfile-and-password-file", func(t *testing.T) {
		t.Setenv(EnvKeyFile, validKey)
		t.Setenv(EnvPasswordFile, passLF)
		want, err := ReadSecret(KeySource{PasswordFile: passLF, KeyFile: validKey})
		if err != nil {
			t.Fatal(err)
		}
		got, err := ReadSecret(KeySource{})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("env combined keyfile + password-file mismatch")
		}
	})

	t.Run("env-combined-keyfile-and-ask-password", func(t *testing.T) {
		t.Setenv(EnvKeyFile, validKey)
		t.Setenv(EnvAskPassword, "1")
		want, err := ReadSecret(KeySource{PasswordFile: passLF, KeyFile: validKey})
		if err != nil {
			t.Fatal(err)
		}
		got, err := ReadSecret(KeySource{
			ReadPasswordFunc: func(prompt string, confirm bool, minLen int) ([]byte, error) {
				return []byte("my-very-strong-passphrase"), nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("env combined keyfile + ask-password mismatch")
		}
	})

	t.Run("explicit-cli-ignores-env", func(t *testing.T) {
		t.Setenv(EnvPasswordFile, passLF)
		t.Setenv(EnvPassphrase, "env-secret-value")
		keyOnly, err := os.ReadFile(validKey)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ReadSecret(KeySource{KeyFile: validKey})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, keyOnly) {
			t.Fatal("explicit KeyFile alone must ignore env password sources")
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

func TestCombineSecretsDomainSeparation(t *testing.T) {
	a := CombineSecrets([]byte("ab"), []byte("cd012345678901234567890123456789"))
	b := CombineSecrets([]byte("a"), []byte("bcd012345678901234567890123456789"))
	if bytes.Equal(a, b) {
		t.Fatal("CombineSecrets must not have concatenation ambiguity")
	}
	if bytes.Equal(a, []byte("ab")) || bytes.Equal(a, []byte("cd012345678901234567890123456789")) {
		t.Fatal("CombineSecrets output must differ from raw inputs")
	}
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

func TestSealOpenWithNonceRoundtrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x31}, 32)
	wrongKey := bytes.Repeat([]byte{0x32}, 32)
	nonce := bytes.Repeat([]byte{0x77}, 24)
	wrongNonce := bytes.Repeat([]byte{0x78}, 24)
	aad := []byte("githidecrypt:nonce-test")

	cases := []struct {
		name      string
		plaintext []byte
	}{
		{name: "empty", plaintext: []byte{}},
		{name: "utf8", plaintext: []byte("archivo-secreto-ñandú.txt")},
		{name: "binary", plaintext: []byte{0x00, 0x01, 0xfe, 0xff}},
		{name: "large", plaintext: bytes.Repeat([]byte("X"), 64*1024)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ct, err := SealWithNonce(key, nonce, tc.plaintext, aad)
			if err != nil {
				t.Fatalf("SealWithNonce: %v", err)
			}
			got, err := OpenWithNonce(key, nonce, ct, aad)
			if err != nil {
				t.Fatalf("OpenWithNonce: %v", err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("roundtrip mismatch")
			}
			if _, err := OpenWithNonce(wrongKey, nonce, ct, aad); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("expected ErrDecryptionFailed for wrong key, got %v", err)
			}
			if _, err := OpenWithNonce(key, wrongNonce, ct, aad); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("expected ErrDecryptionFailed for wrong nonce, got %v", err)
			}
			if _, err := OpenWithNonce(key, nonce, ct, []byte("wrong-aad")); !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("expected ErrDecryptionFailed for wrong aad, got %v", err)
			}
		})
	}
}

func TestRecoveryKeyFormatParseAndWrap(t *testing.T) {
	rk, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatalf("GenerateRecoveryKey: %v", err)
	}
	formatted, err := FormatRecoveryKey(rk)
	if err != nil {
		t.Fatalf("FormatRecoveryKey: %v", err)
	}
	if !strings.HasPrefix(formatted, RecoveryKeyPrefix+"-") {
		t.Fatalf("expected prefix %s-, got %q", RecoveryKeyPrefix, formatted)
	}

	parsed, err := ParseRecoveryKey("  " + strings.ToLower(formatted) + "\n")
	if err != nil {
		t.Fatalf("ParseRecoveryKey: %v", err)
	}
	if !bytes.Equal(parsed, rk) {
		t.Fatal("parsed recovery key mismatch")
	}

	for _, bad := range []string{"", "WRONG-AAAA", "GHC1-TOOSHORT"} {
		if _, err := ParseRecoveryKey(bad); !errors.Is(err, ErrInvalidRecoveryKey) {
			t.Fatalf("ParseRecoveryKey(%q) = %v, want ErrInvalidRecoveryKey", bad, err)
		}
	}

	salt := bytes.Repeat([]byte{0xaa}, 32)
	otherSalt := bytes.Repeat([]byte{0xbb}, 32)
	mk := bytes.Repeat([]byte{0x55}, 32)
	wrapped, err := WrapMasterKey(rk, mk, salt)
	if err != nil {
		t.Fatalf("WrapMasterKey: %v", err)
	}

	unwrapped, err := UnwrapMasterKey(rk, wrapped, salt)
	if err != nil {
		t.Fatalf("UnwrapMasterKey: %v", err)
	}
	if !bytes.Equal(unwrapped, mk) {
		t.Fatal("unwrapped master key mismatch")
	}

	wrongRK, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnwrapMasterKey(wrongRK, wrapped, salt); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for wrong recovery key, got %v", err)
	}
	if _, err := UnwrapMasterKey(rk, wrapped, otherSalt); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("expected ErrDecryptionFailed for mismatched salt AAD, got %v", err)
	}

	dir := t.TempDir()
	rkPath := filepath.Join(dir, "recovery.key")
	if err := WriteRecoveryKeyFile(rkPath, formatted, false); err != nil {
		t.Fatalf("WriteRecoveryKeyFile: %v", err)
	}
	info, err := os.Stat(rkPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("recovery key perm = %o, want 0600", info.Mode().Perm())
	}
	if err := WriteRecoveryKeyFile(rkPath, formatted, false); err == nil {
		t.Fatal("expected overwrite refusal without force")
	}
	fromFile, err := ReadRecoveryKey(rkPath)
	if err != nil {
		t.Fatalf("ReadRecoveryKey: %v", err)
	}
	if !bytes.Equal(fromFile, rk) {
		t.Fatal("ReadRecoveryKey mismatch")
	}
}

func TestReadSecretNoEnv(t *testing.T) {
	t.Setenv(EnvPassphrase, "old-env-secret")
	if _, err := ReadSecret(KeySource{Interactive: false, NoEnv: true}); !errors.Is(err, ErrNoKeySource) {
		t.Fatalf("expected ErrNoKeySource with NoEnv=true, got %v", err)
	}
}
