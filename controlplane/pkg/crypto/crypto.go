// Package crypto provides real standard cryptographic primitives for vipro-vpn
// control-plane services: HMAC-SHA256, AES-256-GCM, Ed25519, SHA-256,
// purpose-derived keys, and constant-time comparison.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

const (
	// MinMasterSecretBytes is the minimum allowed length for signing/encryption secrets.
	MinMasterSecretBytes = 32
	aesGCMNonceBytes     = 12
)

var (
	ErrWeakSecret        = errors.New("crypto: secret must be at least 32 bytes")
	ErrInvalidCiphertext = errors.New("crypto: invalid or tampered ciphertext")
	ErrEmptyPurpose      = errors.New("crypto: key derivation purpose must be non-empty")
)

// SHA256Hex returns the lowercase hexadecimal SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ConstantTimeEqual compares two byte slices in constant time.
func ConstantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// DerivePurposeKey derives a 32-byte purpose-bound subkey using HMAC-SHA256.
func DerivePurposeKey(masterSecret []byte, purpose string) ([]byte, error) {
	if len(masterSecret) < MinMasterSecretBytes {
		return nil, ErrWeakSecret
	}
	if purpose == "" {
		return nil, ErrEmptyPurpose
	}
	mac := hmac.New(sha256.New, masterSecret)
	mac.Write([]byte("vipro-vpn:kdf:v1:"))
	mac.Write([]byte(purpose))
	return mac.Sum(nil), nil
}

// SignHMACSHA256 computes a hex-encoded HMAC-SHA256 tag over payload.
func SignHMACSHA256(key, payload []byte) (string, error) {
	if len(key) < MinMasterSecretBytes {
		return "", ErrWeakSecret
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyHMACSHA256 verifies a hex-encoded HMAC-SHA256 tag in constant time.
func VerifyHMACSHA256(key, payload []byte, sigHex string) bool {
	if len(key) < MinMasterSecretBytes {
		return false
	}
	provided, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	expected := mac.Sum(nil)
	return ConstantTimeEqual(provided, expected)
}

// EncryptAESGCM encrypts plaintext with AES-256-GCM using a 32-byte key and random 12-byte nonce.
// Output is base64url(nonce || ciphertext || tag).
func EncryptAESGCM(key, plaintext, aad []byte) (string, error) {
	if len(key) != 32 {
		return "", fmt.Errorf("crypto: AES-256-GCM requires exactly 32-byte key, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aesGCMNonceBytes)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, aad)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// DecryptAESGCM decrypts a base64url(nonce || ciphertext || tag) payload produced by EncryptAESGCM.
func DecryptAESGCM(key []byte, encoded string, aad []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("crypto: AES-256-GCM requires exactly 32-byte key, got %d", len(key))
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) < aesGCMNonceBytes+16 {
		return nil, ErrInvalidCiphertext
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := raw[:aesGCMNonceBytes]
	ciphertext := raw[aesGCMNonceBytes:]
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	return plain, nil
}

// GenerateEd25519KeyPair generates a fresh Ed25519 key pair.
func GenerateEd25519KeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// SignEd25519 signs message with priv and returns base64url signature.
func SignEd25519(priv ed25519.PrivateKey, message []byte) string {
	sig := ed25519.Sign(priv, message)
	return base64.RawURLEncoding.EncodeToString(sig)
}

// VerifyEd25519 verifies a base64url Ed25519 signature over message.
func VerifyEd25519(pub ed25519.PublicKey, message []byte, sigB64 string) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, message, sig)
}
