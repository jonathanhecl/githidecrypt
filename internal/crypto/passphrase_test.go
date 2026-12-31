package crypto

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateNewPassphrase(t *testing.T) {
	t.Run("rejects-weak-passphrases", func(t *testing.T) {
		cases := []struct {
			name string
			pw   string
		}{
			{"empty", ""},
			{"too-short", "short-pass"},
			{"common-password", "password1234"},
			{"leet-common-password", "P@ssw0rd!2024"},
			{"iloveyou-digits", "iloveyou12345"},
			{"single-repeated-char", "aaaaaaaaaaaa"},
			{"two-char-repeat", "abababababababab"},
			{"too-few-distinct", "aaaabbbbcccc"},
			{"run-repetition", "aaabbbcccddde"},
			{"alphabetic-sequence", "abcdefgh12345"},
			{"mixed-sequence", "Abcd-1234-efgh"},
			{"keyboard-walk", "qwertyuiopasdf"},
			{"periodic-block", "x7k#p2x7k#p2x7k#p2"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := ValidateNewPassphrase([]byte(tc.pw))
				if err == nil {
					t.Fatalf("ValidateNewPassphrase(%q) = nil, want weak error", tc.pw)
				}
				if !errors.Is(err, ErrWeakPassphrase) {
					t.Fatalf("ValidateNewPassphrase(%q) error = %v, want ErrWeakPassphrase", tc.pw, err)
				}
			})
		}
	})

	t.Run("accepts-strong-passphrases", func(t *testing.T) {
		cases := []struct {
			name string
			pw   string
		}{
			{"long-word-passphrase", "silver-lantern-cobalt-voyage"},
			{"long-unique-phrase", "my-very-strong-passphrase"},
			{"mixed-classes", "Tr0ub4dor&3x"},
			{"random-looking-mixed", "X7k#p2Lm9!qR"},
			{"long-lowercase", "quietriverstonevalley"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if err := ValidateNewPassphrase([]byte(tc.pw)); err != nil {
					t.Fatalf("ValidateNewPassphrase(%q) = %v, want nil (bits=%d)", tc.pw, err, EstimatePassphraseEntropyBits([]byte(tc.pw)))
				}
			})
		}
	})
}

func TestEstimatePassphraseEntropyBitsPenalties(t *testing.T) {
	base := EstimatePassphraseEntropyBits([]byte("X7k#p2Lm9!qR"))
	if base < MinNewPassphraseEntropyBits {
		t.Fatalf("expected strong random password to exceed %d bits, got %d", MinNewPassphraseEntropyBits, base)
	}
	repeated := EstimatePassphraseEntropyBits([]byte("X7k#p2X7k#p2X7k#p2"))
	if repeated >= base {
		t.Fatalf("periodic passphrase (%d bits) must score below unique passphrase (%d bits)", repeated, base)
	}
	sequence := EstimatePassphraseEntropyBits([]byte("abcdefghijklmnop"))
	if sequence >= EstimatePassphraseEntropyBits([]byte("xkfpgwrqtbdjmnae")) {
		t.Fatalf("sequential passphrase (%d bits) must score below random-looking one", sequence)
	}
	if got := EstimatePassphraseEntropyBits(nil); got != 0 {
		t.Fatalf("empty passphrase bits = %d, want 0", got)
	}
}

func TestReadSecretValidateStrength(t *testing.T) {
	tmp := t.TempDir()
	weakPass := filepath.Join(tmp, "weak.pass")
	strongPass := filepath.Join(tmp, "strong.pass")
	if err := os.WriteFile(weakPass, []byte("password1234\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(strongPass, []byte("silver-lantern-cobalt-voyage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(tmp, "vault.key")
	if err := GenerateKeyFile(keyFile, false); err != nil {
		t.Fatal(err)
	}

	t.Run("weak-password-file-rejected-when-creating", func(t *testing.T) {
		if _, err := ReadSecret(KeySource{PasswordFile: weakPass, ValidateStrength: true}); !errors.Is(err, ErrWeakPassphrase) {
			t.Fatalf("expected ErrWeakPassphrase, got %v", err)
		}
	})

	t.Run("weak-password-file-allowed-when-unlocking-existing-vault", func(t *testing.T) {
		got, err := ReadSecret(KeySource{PasswordFile: weakPass})
		if err != nil {
			t.Fatalf("unexpected error unlocking with legacy weak passphrase: %v", err)
		}
		if string(got) != "password1234" {
			t.Fatalf("secret = %q, want legacy passphrase", string(got))
		}
	})

	t.Run("strong-password-file-accepted", func(t *testing.T) {
		if _, err := ReadSecret(KeySource{PasswordFile: strongPass, ValidateStrength: true}); err != nil {
			t.Fatalf("unexpected error for strong passphrase: %v", err)
		}
	})

	t.Run("weak-interactive-rejected", func(t *testing.T) {
		_, err := ReadSecret(KeySource{
			AskPassword:      true,
			Interactive:      true,
			Confirm:          true,
			ValidateStrength: true,
			ReadPasswordFunc: func(prompt string, confirm bool, minLen int) ([]byte, error) {
				return []byte("qwertyuiopasdf"), nil
			},
		})
		if !errors.Is(err, ErrWeakPassphrase) {
			t.Fatalf("expected ErrWeakPassphrase, got %v", err)
		}
	})

	t.Run("weak-combined-keyfile-plus-password-rejected", func(t *testing.T) {
		_, err := ReadSecret(KeySource{KeyFile: keyFile, PasswordFile: weakPass, ValidateStrength: true})
		if !errors.Is(err, ErrWeakPassphrase) {
			t.Fatalf("expected ErrWeakPassphrase, got %v", err)
		}
	})

	t.Run("strong-combined-keyfile-plus-password-accepted", func(t *testing.T) {
		got, err := ReadSecret(KeySource{KeyFile: keyFile, PasswordFile: strongPass, ValidateStrength: true})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want, err := ReadSecret(KeySource{KeyFile: keyFile, PasswordFile: strongPass})
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Fatal("strength validation must not alter combined secret derivation")
		}
	})

	t.Run("keyfile-only-unaffected-by-strength-validation", func(t *testing.T) {
		if _, err := ReadSecret(KeySource{KeyFile: keyFile, ValidateStrength: true}); err != nil {
			t.Fatalf("keyfile-only secret must not be subject to passphrase policy: %v", err)
		}
	})
}
