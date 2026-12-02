package crypto

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	// DefaultSaltLen is the byte length of generated Argon2id salts.
	DefaultSaltLen = 32
	// MinSaltLen is the minimum accepted Argon2id salt length.
	MinSaltLen = 16
	// DefaultArgon2Time is the default Argon2id iteration count.
	DefaultArgon2Time uint32 = 3
	// DefaultArgon2Memory is the default Argon2id memory cost in KiB (64 MiB).
	DefaultArgon2Memory uint32 = 64 * 1024
	// DefaultArgon2Threads is the default Argon2id parallelism.
	DefaultArgon2Threads uint8 = 4
	// MasterKeyLen is the byte length of the derived master key and subkeys.
	MasterKeyLen uint32 = 32
)

var (
	// ErrEmptySecret is returned when attempting key derivation with an empty secret.
	ErrEmptySecret = errors.New("crypto: secret must not be empty")
	// ErrInvalidKDFParams is returned when Argon2id parameters fail validation.
	ErrInvalidKDFParams = errors.New("crypto: invalid Argon2id parameters")
	// ErrInvalidMasterKey is returned when a master key has an invalid length.
	ErrInvalidMasterKey = errors.New("crypto: master key must be 32 bytes")
)

// Argon2Params defines the Argon2id parameters used to derive the master key.
// Salt is stored in JSON as a lowercase hexadecimal string.
type Argon2Params struct {
	Salt    []byte `json:"salt"`
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
	KeyLen  uint32 `json:"key_len"`
}

type argon2ParamsJSON struct {
	Salt    string `json:"salt"`
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
	KeyLen  uint32 `json:"key_len"`
}

// MarshalJSON encodes Argon2Params with Salt represented as hex.
func (p Argon2Params) MarshalJSON() ([]byte, error) {
	return json.Marshal(argon2ParamsJSON{
		Salt:    hex.EncodeToString(p.Salt),
		Time:    p.Time,
		Memory:  p.Memory,
		Threads: p.Threads,
		KeyLen:  p.KeyLen,
	})
}

// UnmarshalJSON decodes Argon2Params with Salt parsed from hex.
func (p *Argon2Params) UnmarshalJSON(data []byte) error {
	var raw argon2ParamsJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	salt, err := hex.DecodeString(raw.Salt)
	if err != nil {
		return fmt.Errorf("crypto: invalid hex salt: %w", err)
	}
	p.Salt = salt
	p.Time = raw.Time
	p.Memory = raw.Memory
	p.Threads = raw.Threads
	p.KeyLen = raw.KeyLen
	return nil
}

// Validate checks that Argon2Params are safe and well-formed.
func (p Argon2Params) Validate() error {
	if len(p.Salt) < MinSaltLen {
		return fmt.Errorf("%w: salt length %d < %d", ErrInvalidKDFParams, len(p.Salt), MinSaltLen)
	}
	if p.Time == 0 || p.Memory == 0 || p.Threads == 0 || p.KeyLen != MasterKeyLen {
		return fmt.Errorf("%w: non-zero time/memory/threads and key_len=%d required", ErrInvalidKDFParams, MasterKeyLen)
	}
	return nil
}

// DefaultArgon2Params generates fresh default Argon2id parameters with a random 32-byte salt.
func DefaultArgon2Params() (Argon2Params, error) {
	salt := make([]byte, DefaultSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return Argon2Params{}, fmt.Errorf("crypto: generate salt: %w", err)
	}
	return Argon2Params{
		Salt:    salt,
		Time:    DefaultArgon2Time,
		Memory:  DefaultArgon2Memory,
		Threads: DefaultArgon2Threads,
		KeyLen:  MasterKeyLen,
	}, nil
}

// DeriveMasterKey derives a 32-byte master key from secret using Argon2id.
func DeriveMasterKey(secret []byte, params Argon2Params) ([]byte, error) {
	if len(secret) == 0 {
		return nil, ErrEmptySecret
	}
	if err := params.Validate(); err != nil {
		return nil, err
	}
	key := argon2.IDKey(secret, params.Salt, params.Time, params.Memory, params.Threads, params.KeyLen)
	return key, nil
}

// KeySet holds domain-separated 32-byte subkeys derived via HKDF-SHA256 from the master key.
type KeySet struct {
	MasterKey        []byte
	KeyCheckKey      []byte
	ObjectEncKey     []byte
	ObjectIDKey      []byte
	RefsEncKey       []byte
	FuseFileKey      []byte
	FuseNameKey      []byte
	FuseNameNonceKey []byte
}

// DeriveKeySet expands masterKey and salt into independent domain-separated subkeys.
func DeriveKeySet(masterKey, salt []byte) (*KeySet, error) {
	if len(masterKey) != int(MasterKeyLen) {
		return nil, ErrInvalidMasterKey
	}
	if len(salt) < MinSaltLen {
		return nil, fmt.Errorf("%w: salt length %d < %d", ErrInvalidKDFParams, len(salt), MinSaltLen)
	}

	masterCopy := make([]byte, len(masterKey))
	copy(masterCopy, masterKey)

	specs := []struct {
		info string
		dst  *[]byte
	}{
		{info: "githidecrypt/v1/keycheck", dst: nil},
		{info: "githidecrypt/v1/object-enc", dst: nil},
		{info: "githidecrypt/v1/object-id", dst: nil},
		{info: "githidecrypt/v1/refs-enc", dst: nil},
		{info: "githidecrypt/v1/fuse-file", dst: nil},
		{info: "githidecrypt/v1/fuse-name", dst: nil},
		{info: "githidecrypt/v1/fuse-name-nonce", dst: nil},
	}

	ks := &KeySet{MasterKey: masterCopy}
	specs[0].dst = &ks.KeyCheckKey
	specs[1].dst = &ks.ObjectEncKey
	specs[2].dst = &ks.ObjectIDKey
	specs[3].dst = &ks.RefsEncKey
	specs[4].dst = &ks.FuseFileKey
	specs[5].dst = &ks.FuseNameKey
	specs[6].dst = &ks.FuseNameNonceKey

	for _, s := range specs {
		sub, err := hkdf.Key(sha256.New, masterKey, salt, s.info, int(MasterKeyLen))
		if err != nil {
			ks.Zero()
			return nil, fmt.Errorf("crypto: hkdf %s: %w", s.info, err)
		}
		*s.dst = sub
	}
	return ks, nil
}

// Zero overwrites all key material in the KeySet with zeroes.
func (ks *KeySet) Zero() {
	if ks == nil {
		return
	}
	ZeroBytes(ks.MasterKey)
	ZeroBytes(ks.KeyCheckKey)
	ZeroBytes(ks.ObjectEncKey)
	ZeroBytes(ks.ObjectIDKey)
	ZeroBytes(ks.RefsEncKey)
	ZeroBytes(ks.FuseFileKey)
	ZeroBytes(ks.FuseNameKey)
	ZeroBytes(ks.FuseNameNonceKey)
}

// ZeroBytes overwrites b with zeroes to reduce sensitive key lifetime in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
