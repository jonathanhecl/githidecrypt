package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"
)

const (
	// MinInteractivePasswordLen enforces strong passphrases during interactive setup.
	MinInteractivePasswordLen = 12
	// MinKeyFileBytes is the minimum size for binary key files.
	MinKeyFileBytes = 32
	// LocalKeyRecordVersion is the version of the local cached key record file.
	LocalKeyRecordVersion = 1

	// EnvKeyFile specifies a binary key file path when CLI flags are omitted.
	EnvKeyFile = "GITHIDECRYPT_KEY_FILE"
	// EnvPasswordFile specifies a password file path when CLI flags are omitted.
	EnvPasswordFile = "GITHIDECRYPT_PASSWORD_FILE"
	// EnvPassphrase specifies a passphrase directly for automated environments.
	EnvPassphrase = "GITHIDECRYPT_PASSPHRASE"
	// EnvAskPassword forces an interactive TTY passphrase prompt when set to a truthy value.
	EnvAskPassword = "GITHIDECRYPT_ASK_PASSWORD"
	// EnvRecoveryKeyFile specifies a recovery key file path when CLI flags are omitted.
	EnvRecoveryKeyFile = "GITHIDECRYPT_RECOVERY_KEY_FILE"
	// EnvRecoveryKey specifies a formatted recovery key string directly.
	EnvRecoveryKey = "GITHIDECRYPT_RECOVERY_KEY"
)

var (
	// ErrConflictingKeySources is returned when conflicting password sources are set simultaneously.
	ErrConflictingKeySources = errors.New("crypto: --password and --password-file are mutually exclusive")
	// ErrNoKeySource is returned when no secret source is available.
	ErrNoKeySource = errors.New("crypto: no password or key source provided")
)

// KeySource configures how a secret is obtained from flags, environment, or TTY.
type KeySource struct {
	PasswordFile string
	KeyFile      string
	Passphrase   string
	AskPassword  bool
	Interactive  bool
	Confirm      bool
	MinLen       int
	// ValidateStrength enforces ValidateNewPassphrase on the passphrase component.
	// Set it only when creating or rotating a secret, never when unlocking an existing vault.
	ValidateStrength bool
	Prompt           string
	NoEnv            bool
	ReadPasswordFunc func(prompt string, confirm bool, minLen int) ([]byte, error)
}

// CombineSecrets derives a domain-separated 32-byte combined secret from both a
// password and a key file so that both factors are required simultaneously.
func CombineSecrets(password, keyFile []byte) []byte {
	passSum := sha256.Sum256(password)
	defer ZeroBytes(passSum[:])
	keySum := sha256.Sum256(keyFile)
	defer ZeroBytes(keySum[:])

	h := sha256.New()
	_, _ = h.Write([]byte("githidecrypt/v1/combined-secret\x00"))
	_, _ = h.Write(passSum[:])
	_, _ = h.Write(keySum[:])
	return h.Sum(nil)
}

func isTruthyEnv(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func readInteractive(src KeySource) ([]byte, error) {
	if src.ReadPasswordFunc != nil {
		prompt := src.Prompt
		if prompt == "" {
			prompt = "Enter githidecrypt passphrase: "
		}
		minLen := src.MinLen
		if src.Confirm && minLen == 0 {
			minLen = MinInteractivePasswordLen
		}
		pw, err := src.ReadPasswordFunc(prompt, src.Confirm, minLen)
		if err != nil {
			return nil, err
		}
		if len(pw) == 0 {
			ZeroBytes(pw)
			return nil, ErrEmptySecret
		}
		if minLen > 0 && len(pw) < minLen {
			ZeroBytes(pw)
			return nil, fmt.Errorf("crypto: passphrase must be at least %d characters", minLen)
		}
		return pw, nil
	}
	return readInteractiveTTY(src)
}

func resolveSecretPair(keyPath, passFile, passphrase string, askPass bool, src KeySource) ([]byte, error) {
	var keyBytes []byte
	if keyPath != "" {
		var err error
		keyBytes, err = readBinaryKeyFile(keyPath)
		if err != nil {
			return nil, err
		}
	}

	var passBytes []byte
	var err error
	switch {
	case passFile != "":
		passBytes, err = readPasswordFile(passFile)
	case passphrase != "":
		passBytes = append([]byte(nil), passphrase...)
	case askPass:
		passBytes, err = readInteractive(src)
	}
	if err != nil {
		ZeroBytes(keyBytes)
		return nil, err
	}
	if len(passBytes) > 0 && src.ValidateStrength {
		if err := ValidateNewPassphrase(passBytes); err != nil {
			ZeroBytes(keyBytes)
			ZeroBytes(passBytes)
			return nil, err
		}
	}

	if len(keyBytes) > 0 && len(passBytes) > 0 {
		defer ZeroBytes(keyBytes)
		defer ZeroBytes(passBytes)
		return CombineSecrets(passBytes, keyBytes), nil
	}
	if len(keyBytes) > 0 {
		return keyBytes, nil
	}
	return passBytes, nil
}

// ReadSecret resolves a raw secret from explicit files, environment variables, or /dev/tty.
// A binary key file and a password source may be combined simultaneously.
func ReadSecret(src KeySource) ([]byte, error) {
	explicitPassCount := 0
	if src.PasswordFile != "" {
		explicitPassCount++
	}
	if src.Passphrase != "" {
		explicitPassCount++
	}
	if src.AskPassword {
		explicitPassCount++
	}
	if explicitPassCount > 1 {
		return nil, ErrConflictingKeySources
	}

	if src.KeyFile != "" || explicitPassCount > 0 {
		return resolveSecretPair(src.KeyFile, src.PasswordFile, src.Passphrase, src.AskPassword, src)
	}

	if !src.NoEnv {
		envKey := os.Getenv(EnvKeyFile)
		envPassFile := os.Getenv(EnvPasswordFile)
		envPass := os.Getenv(EnvPassphrase)
		envAskPass := isTruthyEnv(os.Getenv(EnvAskPassword))

		if envAskPass && (envPassFile != "" || envPass != "") {
			return nil, ErrConflictingKeySources
		}

		if envKey != "" || envPassFile != "" || envPass != "" || envAskPass {
			return resolveSecretPair(envKey, envPassFile, envPass, envAskPass, src)
		}
	}

	if !src.Interactive {
		return nil, ErrNoKeySource
	}
	return resolveSecretPair("", "", "", true, src)
}

func readBinaryKeyFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("crypto: read key file %s: %w", path, err)
	}
	if len(data) < MinKeyFileBytes {
		ZeroBytes(data)
		return nil, fmt.Errorf("crypto: key file %s must be at least %d bytes (got %d)", path, MinKeyFileBytes, len(data))
	}
	return data, nil
}

func readPasswordFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("crypto: read password file %s: %w", path, err)
	}
	// Strip at most one trailing CRLF or LF added by editors.
	if bytes.HasSuffix(data, []byte("\r\n")) {
		data = data[:len(data)-2]
	} else if bytes.HasSuffix(data, []byte("\n")) {
		data = data[:len(data)-1]
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("crypto: password file %s is empty", path)
	}
	return data, nil
}

func readInteractiveTTY(src KeySource) ([]byte, error) {
	// Open /dev/tty directly so stdin remains untouched during git remote-helper runs.
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("crypto: cannot open /dev/tty for password prompt (use --key-file, --password-file, or %s): %w", EnvKeyFile, err)
	}
	defer tty.Close()

	prompt := src.Prompt
	if prompt == "" {
		prompt = "Enter githidecrypt passphrase: "
	}

	minLen := src.MinLen
	if src.Confirm && minLen == 0 {
		minLen = MinInteractivePasswordLen
	}

	if _, err := io.WriteString(tty, prompt); err != nil {
		return nil, err
	}
	first, err := term.ReadPassword(int(tty.Fd()))
	_, _ = io.WriteString(tty, "\n")
	if err != nil {
		return nil, fmt.Errorf("crypto: read passphrase: %w", err)
	}

	if len(first) == 0 {
		ZeroBytes(first)
		return nil, ErrEmptySecret
	}
	if minLen > 0 && len(first) < minLen {
		ZeroBytes(first)
		return nil, fmt.Errorf("crypto: passphrase must be at least %d characters", minLen)
	}

	if src.Confirm {
		if _, err := io.WriteString(tty, "Confirm githidecrypt passphrase: "); err != nil {
			ZeroBytes(first)
			return nil, err
		}
		second, err := term.ReadPassword(int(tty.Fd()))
		_, _ = io.WriteString(tty, "\n")
		if err != nil {
			ZeroBytes(first)
			return nil, fmt.Errorf("crypto: confirm passphrase: %w", err)
		}
		match := bytes.Equal(first, second)
		ZeroBytes(second)
		if !match {
			ZeroBytes(first)
			return nil, errors.New("crypto: passphrases do not match")
		}
	}

	return first, nil
}

// GenerateKeyFile creates a 32-byte CSPRNG binary key file with 0600 permissions.
func GenerateKeyFile(path string, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("crypto: key file %s already exists (use --force to overwrite)", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("crypto: create key directory: %w", err)
	}

	key := make([]byte, MinKeyFileBytes)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("crypto: generate random key: %w", err)
	}
	defer ZeroBytes(key)

	return writeAtomicSecretFile(path, key, 0o600)
}

// LocalKeyRecord stores the derived master key and Argon2id metadata locally under .git/githidecrypt/remotes/.
type LocalKeyRecord struct {
	Version          int          `json:"version"`
	MasterKey        string       `json:"master_key"`
	KDFParams        Argon2Params `json:"kdf_params"`
	KeyCheck         string       `json:"key_check"`
	RecoverySlotData string       `json:"recovery_slot,omitempty"`
}

// MasterKeyBytes decodes the stored base64 master key.
func (r *LocalKeyRecord) MasterKeyBytes() ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(r.MasterKey)
	if err != nil {
		return nil, fmt.Errorf("crypto: decode master key: %w", err)
	}
	if len(raw) != int(MasterKeyLen) {
		ZeroBytes(raw)
		return nil, ErrInvalidMasterKey
	}
	return raw, nil
}

// DeriveLocalKeySet expands the stored master key into a KeySet.
func (r *LocalKeyRecord) DeriveLocalKeySet() (*KeySet, error) {
	mk, err := r.MasterKeyBytes()
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(mk)
	return DeriveKeySet(mk, r.KDFParams.Salt)
}

// NewLocalKeyRecord constructs a LocalKeyRecord from a master key, KDF params, and encrypted key check.
func NewLocalKeyRecord(masterKey []byte, params Argon2Params, keyCheck string) (*LocalKeyRecord, error) {
	if len(masterKey) != int(MasterKeyLen) {
		return nil, ErrInvalidMasterKey
	}
	return &LocalKeyRecord{
		Version:   LocalKeyRecordVersion,
		MasterKey: base64.StdEncoding.EncodeToString(masterKey),
		KDFParams: params,
		KeyCheck:  keyCheck,
	}, nil
}

// SafeRemoteFilename returns a traversal-safe filename stem for a remote name or URL.
func SafeRemoteFilename(name string) string {
	if name == "" {
		return "default"
	}
	// If it looks like a normal git remote name (alphanumeric, '-', '_'), keep it readable.
	safe := true
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			safe = false
			break
		}
	}
	if safe && !strings.HasPrefix(name, ".") {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return "url-" + hex.EncodeToString(sum[:12])
}

// LocalKeyDir returns the directory inside gitDir that stores cached remote key records.
func LocalKeyDir(gitDir string) string {
	return filepath.Join(gitDir, "githidecrypt", "remotes")
}

// LocalKeyPath returns the path inside gitDir for storing a remote's key record.
func LocalKeyPath(gitDir, remoteName string) string {
	return filepath.Join(LocalKeyDir(gitDir), SafeRemoteFilename(remoteName)+".key")
}

// SaveLocalKey atomically writes the LocalKeyRecord with strict 0600/0700 permissions.
func SaveLocalKey(gitDir, remoteName string, rec *LocalKeyRecord) error {
	path := LocalKeyPath(gitDir, remoteName)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("crypto: create local key dir: %w", err)
	}
	_ = os.Chmod(filepath.Join(gitDir, "githidecrypt"), 0o700)
	_ = os.Chmod(dir, 0o700)

	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("crypto: marshal local key: %w", err)
	}
	data = append(data, '\n')
	defer ZeroBytes(data)

	return writeAtomicSecretFile(path, data, 0o600)
}

// LoadLocalKey reads the LocalKeyRecord for remoteName from gitDir.
func LoadLocalKey(gitDir, remoteName string) (*LocalKeyRecord, error) {
	return LoadLocalKeyFile(LocalKeyPath(gitDir, remoteName))
}

// LoadLocalKeyFile reads a LocalKeyRecord from an explicit path.
func LoadLocalKeyFile(path string) (*LocalKeyRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(data)

	var rec LocalKeyRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("crypto: parse local key %s: %w", path, err)
	}
	if rec.Version != LocalKeyRecordVersion {
		return nil, fmt.Errorf("crypto: unsupported local key version %d", rec.Version)
	}
	return &rec, nil
}

// DeleteLocalKey overwrites the local key file with zeroes before removing it.
func DeleteLocalKey(gitDir, remoteName string) error {
	path := LocalKeyPath(gitDir, remoteName)
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Size() > 0 && info.Size() < 1<<20 {
		zeros := make([]byte, info.Size())
		_ = os.WriteFile(path, zeros, 0o600)
	}
	return os.Remove(path)
}

func writeAtomicSecretFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("crypto: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
