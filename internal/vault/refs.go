package vault

import (
	"encoding/json"
	"fmt"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
)

// RefState holds the encrypted Git reference map, HEAD symbolic ref, and object format.
type RefState struct {
	Version      int               `json:"version"`
	ObjectFormat string            `json:"object_format"`
	Head         string            `json:"head"`
	Refs         map[string]string `json:"refs"`
}

// NewRefState creates an initialized RefState for the given object format.
func NewRefState(objectFormat string) *RefState {
	if objectFormat == "" {
		objectFormat = "sha1"
	}
	return &RefState{
		Version:      VaultVersion,
		ObjectFormat: objectFormat,
		Refs:         make(map[string]string),
	}
}

// EncryptRefs serializes and encrypts state using ks.RefsEncKey.
func EncryptRefs(ks *crypto.KeySet, state *RefState) ([]byte, error) {
	if state == nil {
		return nil, fmt.Errorf("vault: nil ref state")
	}
	if state.Version == 0 {
		state.Version = VaultVersion
	}
	if state.ObjectFormat == "" {
		state.ObjectFormat = "sha1"
	}
	if state.Refs == nil {
		state.Refs = make(map[string]string)
	}
	plain, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("vault: marshal refs: %w", err)
	}
	defer crypto.ZeroBytes(plain)
	return crypto.Seal(ks.RefsEncKey, plain, []byte(RefsAAD))
}

// DecryptRefs decrypts and unmarshals refs.enc into a RefState.
func DecryptRefs(ks *crypto.KeySet, data []byte) (*RefState, error) {
	plain, err := crypto.Open(ks.RefsEncKey, data, []byte(RefsAAD))
	if err != nil {
		return nil, fmt.Errorf("vault: decrypt refs: %w", err)
	}
	defer crypto.ZeroBytes(plain)

	var state RefState
	if err := json.Unmarshal(plain, &state); err != nil {
		return nil, fmt.Errorf("vault: parse refs: %w", err)
	}
	if state.Version != VaultVersion {
		return nil, fmt.Errorf("vault: unsupported refs version %d", state.Version)
	}
	if state.ObjectFormat == "" {
		state.ObjectFormat = "sha1"
	}
	if state.Refs == nil {
		state.Refs = make(map[string]string)
	}
	return &state, nil
}
