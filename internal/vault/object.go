package vault

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"

	"github.com/jonathanhecl/githidecrypt/internal/crypto"
	"github.com/jonathanhecl/githidecrypt/internal/gitexec"
)

var (
	// ErrInvalidObjectPayload is returned when a decrypted Git object envelope fails parsing.
	ErrInvalidObjectPayload = errors.New("vault: invalid decrypted object payload")
)

// OpaqueObjectID computes the deterministic, keyed opaque identifier for a Git OID.
func OpaqueObjectID(ks *crypto.KeySet, oid string) string {
	mac := hmac.New(sha256.New, ks.ObjectIDKey)
	mac.Write([]byte(strings.ToLower(strings.TrimSpace(oid))))
	return hex.EncodeToString(mac.Sum(nil))
}

// ObjectPath returns the repository-relative encrypted file path for opaqueID.
func ObjectPath(opaqueID string) string {
	return "objects/" + opaqueID[:2] + "/" + opaqueID[2:] + ".enc"
}

// ParseOpaqueIDFromPath extracts the 64-hex opaqueID from "objects/<2hex>/<62hex>.enc".
func ParseOpaqueIDFromPath(path string) (string, bool) {
	if !strings.HasPrefix(path, "objects/") || !strings.HasSuffix(path, ".enc") {
		return "", false
	}
	rest := strings.TrimSuffix(strings.TrimPrefix(path, "objects/"), ".enc")
	if len(rest) != 65 || rest[2] != '/' {
		return "", false
	}
	id := rest[:2] + rest[3:]
	if _, err := hex.DecodeString(id); err != nil {
		return "", false
	}
	return id, true
}

// EncryptObject encrypts a single Git object with XChaCha20-Poly1305 bound to its opaque ID.
func EncryptObject(ks *crypto.KeySet, obj gitexec.RawObject) (opaqueID, path string, ciphertext []byte, err error) {
	opaqueID = OpaqueObjectID(ks, obj.OID)
	path = ObjectPath(opaqueID)

	header := fmt.Sprintf("%s %d\x00", obj.Type, len(obj.Content))
	plaintext := make([]byte, len(header)+len(obj.Content))
	copy(plaintext, header)
	copy(plaintext[len(header):], obj.Content)
	defer crypto.ZeroBytes(plaintext)

	aad := []byte(ObjectAADPrefix + opaqueID)
	ciphertext, err = crypto.Seal(ks.ObjectEncKey, plaintext, aad)
	if err != nil {
		return "", "", nil, fmt.Errorf("vault: encrypt object %s: %w", obj.OID, err)
	}
	return opaqueID, path, ciphertext, nil
}

// DecryptObject decrypts ciphertext expecting it to belong to expectedOID.
// Binding AAD to expectedOID's opaque ID prevents object-swapping attacks on the remote.
func DecryptObject(ks *crypto.KeySet, expectedOID string, ciphertext []byte) (gitexec.RawObject, error) {
	opaqueID := OpaqueObjectID(ks, expectedOID)
	obj, err := decryptObjectByOpaqueID(ks, opaqueID, ciphertext)
	if err != nil {
		return gitexec.RawObject{}, fmt.Errorf("vault: object %s: %w", expectedOID, err)
	}
	obj.OID = strings.ToLower(strings.TrimSpace(expectedOID))
	return obj, nil
}

func decryptObjectByOpaqueID(ks *crypto.KeySet, opaqueID string, ciphertext []byte) (gitexec.RawObject, error) {
	aad := []byte(ObjectAADPrefix + opaqueID)
	plain, err := crypto.Open(ks.ObjectEncKey, ciphertext, aad)
	if err != nil {
		return gitexec.RawObject{}, err
	}

	nulIdx := bytes.IndexByte(plain, 0)
	if nulIdx <= 0 {
		return gitexec.RawObject{}, ErrInvalidObjectPayload
	}
	header := string(plain[:nulIdx])
	spIdx := strings.IndexByte(header, ' ')
	if spIdx <= 0 {
		return gitexec.RawObject{}, ErrInvalidObjectPayload
	}
	objType := header[:spIdx]
	switch objType {
	case "blob", "tree", "commit", "tag":
	default:
		return gitexec.RawObject{}, fmt.Errorf("%w: unknown type %q", ErrInvalidObjectPayload, objType)
	}

	size, err := strconv.Atoi(header[spIdx+1:])
	if err != nil || size < 0 {
		return gitexec.RawObject{}, ErrInvalidObjectPayload
	}
	body := plain[nulIdx+1:]
	if len(body) != size {
		return gitexec.RawObject{}, fmt.Errorf("%w: size mismatch header=%d body=%d", ErrInvalidObjectPayload, size, len(body))
	}

	return gitexec.RawObject{
		Type:    objType,
		Content: body,
	}, nil
}

// ComputeGitOID computes the Git object ID ("<type> <size>\x00<content>") for sha1 or sha256.
func ComputeGitOID(objectFormat, objType string, content []byte) (string, error) {
	var h hash.Hash
	switch strings.ToLower(strings.TrimSpace(objectFormat)) {
	case "", "sha1":
		h = sha1.New()
	case "sha256":
		h = sha256.New()
	default:
		return "", fmt.Errorf("vault: unsupported object format %q", objectFormat)
	}
	fmt.Fprintf(h, "%s %d\x00", objType, len(content))
	h.Write(content)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// DecryptAndVerifyObjectByOpaqueID decrypts an object stored at opaqueID, recomputes its
// Git OID under objectFormat, and confirms HMAC(ObjectIDKey, oid) matches opaqueID.
func DecryptAndVerifyObjectByOpaqueID(ks *crypto.KeySet, opaqueID, objectFormat string, ciphertext []byte) (gitexec.RawObject, error) {
	obj, err := decryptObjectByOpaqueID(ks, opaqueID, ciphertext)
	if err != nil {
		return gitexec.RawObject{}, err
	}
	oid, err := ComputeGitOID(objectFormat, obj.Type, obj.Content)
	if err != nil {
		return gitexec.RawObject{}, err
	}
	if gotOpaque := OpaqueObjectID(ks, oid); gotOpaque != opaqueID {
		return gitexec.RawObject{}, fmt.Errorf("%w: opaque ID mismatch for computed OID %s", ErrInvalidObjectPayload, oid)
	}
	obj.OID = oid
	return obj, nil
}
