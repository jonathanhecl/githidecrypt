package vault

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
)

const (
	// VaultVersion is the format version stored in vault.json.
	VaultVersion = 1
	// HeaderFile is the plaintext JSON header path inside the opaque remote vault.
	HeaderFile = "vault.json"
	// RefsFile is the encrypted refs manifest path inside the opaque remote vault.
	RefsFile = "refs.enc"
	// DefaultVaultBranch is the single neutral branch exposed on the remote repository.
	DefaultVaultBranch = "main"

	// KeyCheckSentinel is encrypted into Header.KeyCheck to verify keys before decryption.
	KeyCheckSentinel = "githidecrypt-vault-v1-ok"
	// KeyCheckAAD binds the key check ciphertext to its domain.
	KeyCheckAAD = "githidecrypt:v1:keycheck"
	// RefsAAD binds the refs manifest ciphertext to its domain.
	RefsAAD = "githidecrypt:v1:refs"
	// ObjectAADPrefix binds each object ciphertext to its opaque object ID.
	ObjectAADPrefix = "githidecrypt:v1:obj:"
)

var (
	// ErrWrongKey is returned when the supplied secret or key fails the vault key check.
	ErrWrongKey = errors.New("vault: wrong password or key")
	// ErrInvalidHeader is returned when vault.json is missing required fields or has an unsupported version.
	ErrInvalidHeader = errors.New("vault: invalid vault.json header")
)

// RecoverySlot wraps the vault master key under an exportable recovery key.
type RecoverySlot struct {
	Version          int    `json:"version"`
	WrappedMasterKey string `json:"wrapped_master_key"`
}

// Header stores the non-secret KDF parameters and encrypted key-verification token in vault.json.
type Header struct {
	Version      int                 `json:"version"`
	Cipher       string              `json:"cipher"`
	KDF          string              `json:"kdf"`
	KDFParams    crypto.Argon2Params `json:"kdf_params"`
	KeyCheck     string              `json:"key_check"`
	RecoverySlot *RecoverySlot       `json:"recovery_slot,omitempty"`
}

// NewHeader constructs a Header encrypted with ks.KeyCheckKey.
func NewHeader(ks *crypto.KeySet, params crypto.Argon2Params) (*Header, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}
	env, err := crypto.Seal(ks.KeyCheckKey, []byte(KeyCheckSentinel), []byte(KeyCheckAAD))
	if err != nil {
		return nil, fmt.Errorf("vault: create key check: %w", err)
	}
	return &Header{
		Version:   VaultVersion,
		Cipher:    "xchacha20-poly1305",
		KDF:       "argon2id",
		KDFParams: params,
		KeyCheck:  base64.StdEncoding.EncodeToString(env),
	}, nil
}

// VerifyKey checks whether ks matches the vault's key_check ciphertext.
func (h *Header) VerifyKey(ks *crypto.KeySet) error {
	if h == nil {
		return ErrInvalidHeader
	}
	raw, err := base64.StdEncoding.DecodeString(h.KeyCheck)
	if err != nil {
		return fmt.Errorf("%w: decode key_check: %v", ErrInvalidHeader, err)
	}
	plain, err := crypto.Open(ks.KeyCheckKey, raw, []byte(KeyCheckAAD))
	if err != nil {
		return ErrWrongKey
	}
	if string(plain) != KeyCheckSentinel {
		return ErrWrongKey
	}
	return nil
}

// SetRecoverySlot wraps masterKey with recoveryKey and stores it in h.RecoverySlot.
func (h *Header) SetRecoverySlot(recoveryKey, masterKey []byte) error {
	if h == nil {
		return ErrInvalidHeader
	}
	wrapped, err := crypto.WrapMasterKey(recoveryKey, masterKey, h.KDFParams.Salt)
	if err != nil {
		return err
	}
	h.RecoverySlot = &RecoverySlot{
		Version:          VaultVersion,
		WrappedMasterKey: wrapped,
	}
	return nil
}

// RecoverMasterKey unwraps the master key using recoveryKey and verifies it against KeyCheck.
func (h *Header) RecoverMasterKey(recoveryKey []byte) ([]byte, error) {
	if h == nil {
		return nil, ErrInvalidHeader
	}
	if h.RecoverySlot == nil || h.RecoverySlot.WrappedMasterKey == "" {
		return nil, fmt.Errorf("%w: no recovery key configured for this vault", ErrWrongKey)
	}
	mk, err := crypto.UnwrapMasterKey(recoveryKey, h.RecoverySlot.WrappedMasterKey, h.KDFParams.Salt)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWrongKey, err)
	}
	ks, err := crypto.DeriveKeySet(mk, h.KDFParams.Salt)
	if err != nil {
		crypto.ZeroBytes(mk)
		return nil, err
	}
	defer ks.Zero()
	if err := h.VerifyKey(ks); err != nil {
		crypto.ZeroBytes(mk)
		return nil, err
	}
	return mk, nil
}

// ClearRecoverySlot removes any configured recovery key slot from the header.
func (h *Header) ClearRecoverySlot() {
	if h != nil {
		h.RecoverySlot = nil
	}
}

// MarshalJSONBytes serializes Header as formatted JSON.
func (h *Header) MarshalJSONBytes() ([]byte, error) {
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// ParseHeader decodes and validates a vault.json payload.
func ParseHeader(data []byte) (*Header, error) {
	var h Header
	if err := json.Unmarshal(data, &h); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidHeader, err)
	}
	if h.Version != VaultVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidHeader, h.Version)
	}
	if h.Cipher != "xchacha20-poly1305" || h.KDF != "argon2id" {
		return nil, fmt.Errorf("%w: unsupported cipher=%q kdf=%q", ErrInvalidHeader, h.Cipher, h.KDF)
	}
	if err := h.KDFParams.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidHeader, err)
	}
	if h.KeyCheck == "" {
		return nil, fmt.Errorf("%w: missing key_check", ErrInvalidHeader)
	}
	return &h, nil
}
