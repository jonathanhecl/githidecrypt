package crypto

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// RecoveryKeyBytes is the raw length of a CSPRNG recovery key.
	RecoveryKeyBytes = 32
	// RecoveryKeyPrefix identifies githidecrypt v1 formatted recovery keys.
	RecoveryKeyPrefix = "GHC1"
	// RecoveryAADPrefix binds wrapped master key envelopes to the vault salt.
	RecoveryAADPrefix = "githidecrypt:v1:recovery:"
)

var (
	// ErrInvalidRecoveryKey is returned when a recovery key string fails format validation.
	ErrInvalidRecoveryKey = errors.New("crypto: invalid recovery key format")
)

var recoveryB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateRecoveryKey creates a 32-byte CSPRNG recovery key.
func GenerateRecoveryKey() ([]byte, error) {
	raw := make([]byte, RecoveryKeyBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("crypto: generate recovery key: %w", err)
	}
	return raw, nil
}

// FormatRecoveryKey formats a 32-byte recovery key into a human-friendly grouped Base32 string.
func FormatRecoveryKey(raw []byte) (string, error) {
	if len(raw) != RecoveryKeyBytes {
		return "", fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidRecoveryKey, RecoveryKeyBytes, len(raw))
	}
	enc := recoveryB32.EncodeToString(raw)
	var b strings.Builder
	b.WriteString(RecoveryKeyPrefix)
	for i := 0; i < len(enc); i += 4 {
		b.WriteByte('-')
		end := i + 4
		if end > len(enc) {
			end = len(enc)
		}
		b.WriteString(enc[i:end])
	}
	return b.String(), nil
}

// ParseRecoveryKey normalizes and decodes a formatted recovery key string back into 32 raw bytes.
func ParseRecoveryKey(formatted string) ([]byte, error) {
	norm := strings.ToUpper(strings.TrimSpace(formatted))
	rest, ok := strings.CutPrefix(norm, RecoveryKeyPrefix+"-")
	if !ok {
		return nil, fmt.Errorf("%w: missing %s- prefix", ErrInvalidRecoveryKey, RecoveryKeyPrefix)
	}
	var cleaned strings.Builder
	cleaned.Grow(len(rest))
	for _, r := range rest {
		if r == '-' || r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		cleaned.WriteRune(r)
	}
	raw, err := recoveryB32.DecodeString(cleaned.String())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRecoveryKey, err)
	}
	if len(raw) != RecoveryKeyBytes {
		ZeroBytes(raw)
		return nil, fmt.Errorf("%w: decoded length %d != %d", ErrInvalidRecoveryKey, len(raw), RecoveryKeyBytes)
	}
	return raw, nil
}

// WrapMasterKey encrypts masterKey under recoveryKey bound to salt via AEAD associated data.
func WrapMasterKey(recoveryKey, masterKey, salt []byte) (string, error) {
	if len(recoveryKey) != RecoveryKeyBytes {
		return "", ErrInvalidRecoveryKey
	}
	if len(masterKey) != int(MasterKeyLen) {
		return "", ErrInvalidMasterKey
	}
	if len(salt) < MinSaltLen {
		return "", ErrInvalidKDFParams
	}
	aad := []byte(RecoveryAADPrefix + hex.EncodeToString(salt))
	env, err := Seal(recoveryKey, masterKey, aad)
	if err != nil {
		return "", fmt.Errorf("crypto: wrap master key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(env), nil
}

// UnwrapMasterKey decrypts a base64 wrapped master key envelope using recoveryKey and salt.
func UnwrapMasterKey(recoveryKey []byte, wrappedB64 string, salt []byte) ([]byte, error) {
	if len(recoveryKey) != RecoveryKeyBytes {
		return nil, ErrInvalidRecoveryKey
	}
	if len(salt) < MinSaltLen {
		return nil, ErrInvalidKDFParams
	}
	env, err := base64.StdEncoding.DecodeString(strings.TrimSpace(wrappedB64))
	if err != nil {
		return nil, fmt.Errorf("crypto: decode wrapped master key: %w", err)
	}
	aad := []byte(RecoveryAADPrefix + hex.EncodeToString(salt))
	mk, err := Open(recoveryKey, env, aad)
	if err != nil {
		return nil, err
	}
	if len(mk) != int(MasterKeyLen) {
		ZeroBytes(mk)
		return nil, ErrInvalidMasterKey
	}
	return mk, nil
}

// ReadRecoveryKey loads and parses a formatted recovery key from filePath or environment variables.
func ReadRecoveryKey(filePath string) ([]byte, error) {
	if filePath != "" {
		data, err := os.ReadFile(filePath)
		if err != nil {
			return nil, fmt.Errorf("crypto: read recovery key file %s: %w", filePath, err)
		}
		defer ZeroBytes(data)
		return ParseRecoveryKey(string(data))
	}
	if envFile := os.Getenv(EnvRecoveryKeyFile); envFile != "" {
		data, err := os.ReadFile(envFile)
		if err != nil {
			return nil, fmt.Errorf("crypto: read recovery key file %s: %w", envFile, err)
		}
		defer ZeroBytes(data)
		return ParseRecoveryKey(string(data))
	}
	if envVal := os.Getenv(EnvRecoveryKey); envVal != "" {
		return ParseRecoveryKey(envVal)
	}
	return nil, ErrNoKeySource
}

// WriteRecoveryKeyFile atomically saves formatted to path with 0600 permissions.
func WriteRecoveryKeyFile(path, formatted string, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("crypto: recovery key file %s already exists (use --force to overwrite)", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("crypto: create recovery key dir: %w", err)
	}
	data := []byte(strings.TrimSpace(formatted) + "\n")
	defer ZeroBytes(data)
	return writeAtomicSecretFile(path, data, 0o600)
}
