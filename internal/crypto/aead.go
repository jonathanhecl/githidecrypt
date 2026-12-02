package crypto

import (
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// EnvelopeVersion is the current binary envelope format version.
	EnvelopeVersion byte = 1
	// EnvelopeHeaderSize is magic (3 bytes) + version (1 byte) + XChaCha20 nonce (24 bytes).
	EnvelopeHeaderSize = 4 + chacha20poly1305.NonceSizeX
)

var (
	envelopeMagic = [4]byte{'G', 'H', 'C', EnvelopeVersion}

	// ErrInvalidEnvelope is returned when ciphertext does not match the GHC1 envelope format.
	ErrInvalidEnvelope = errors.New("crypto: invalid encrypted envelope")
	// ErrDecryptionFailed is returned when AEAD authentication or decryption fails.
	ErrDecryptionFailed = errors.New("crypto: decryption failed")
)

// Seal encrypts plaintext with XChaCha20-Poly1305 using a fresh CSPRNG 24-byte nonce
// and returns the framed envelope: "GHC\x01" || nonce(24) || ciphertext+tag.
func Seal(key, plaintext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: init xchacha20-poly1305: %w", err)
	}

	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("crypto: generate nonce: %w", err)
	}

	out := make([]byte, EnvelopeHeaderSize, EnvelopeHeaderSize+len(plaintext)+aead.Overhead())
	copy(out[:4], envelopeMagic[:])
	copy(out[4:EnvelopeHeaderSize], nonce)
	out = aead.Seal(out, nonce, plaintext, aad)
	return out, nil
}

// Open validates the GHC1 envelope header and decrypts/authenticates the payload.
func Open(key, envelope, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: init xchacha20-poly1305: %w", err)
	}
	if len(envelope) < EnvelopeHeaderSize+aead.Overhead() {
		return nil, ErrInvalidEnvelope
	}
	if envelope[0] != envelopeMagic[0] || envelope[1] != envelopeMagic[1] || envelope[2] != envelopeMagic[2] || envelope[3] != envelopeMagic[3] {
		return nil, ErrInvalidEnvelope
	}

	nonce := envelope[4:EnvelopeHeaderSize]
	ciphertext := envelope[EnvelopeHeaderSize:]
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}
	return plaintext, nil
}

// SealWithNonce encrypts plaintext using a caller-supplied 24-byte nonce (used for
// deterministic synthetic-IV filename encryption in FUSE).
func SealWithNonce(key, nonce, plaintext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: init xchacha20-poly1305: %w", err)
	}
	if len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, fmt.Errorf("crypto: invalid nonce length %d", len(nonce))
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

// OpenWithNonce decrypts raw AEAD ciphertext+tag using a caller-supplied 24-byte nonce.
func OpenWithNonce(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: init xchacha20-poly1305: %w", err)
	}
	if len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, fmt.Errorf("crypto: invalid nonce length %d", len(nonce))
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecryptionFailed, err)
	}
	return plaintext, nil
}
