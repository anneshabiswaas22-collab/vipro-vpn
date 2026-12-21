package crypto

import (
	"bytes"
	"testing"
)

func TestCryptoPrimitivesRoundTripAndTamperRejection(t *testing.T) {
	master := []byte("0123456789abcdef0123456789abcdef-vipro-test")

	if _, err := DerivePurposeKey([]byte("short"), "audit"); err != ErrWeakSecret {
		t.Fatalf("expected ErrWeakSecret for short key, got %v", err)
	}
	if _, err := DerivePurposeKey(master, ""); err != ErrEmptyPurpose {
		t.Fatalf("expected ErrEmptyPurpose, got %v", err)
	}

	k1, err := DerivePurposeKey(master, "mcp-signing")
	if err != nil || len(k1) != 32 {
		t.Fatalf("DerivePurposeKey failed: %v (len=%d)", err, len(k1))
	}
	k2, _ := DerivePurposeKey(master, "other-purpose")
	if bytes.Equal(k1, k2) {
		t.Fatal("distinct purposes produced identical derived keys")
	}

	payload := []byte(`{"tenant":"t1","action":"invoke"}`)
	sig, err := SignHMACSHA256(k1, payload)
	if err != nil {
		t.Fatalf("SignHMACSHA256 failed: %v", err)
	}
	if !VerifyHMACSHA256(k1, payload, sig) {
		t.Fatal("VerifyHMACSHA256 rejected valid signature")
	}
	if VerifyHMACSHA256(k1, []byte(`{"tenant":"t2"}`), sig) {
		t.Fatal("VerifyHMACSHA256 accepted tampered payload")
	}

	aad := []byte("tenant:t1")
	enc, err := EncryptAESGCM(k1, payload, aad)
	if err != nil {
		t.Fatalf("EncryptAESGCM failed: %v", err)
	}
	dec, err := DecryptAESGCM(k1, enc, aad)
	if err != nil || !bytes.Equal(dec, payload) {
		t.Fatalf("DecryptAESGCM mismatch: err=%v dec=%q", err, string(dec))
	}
	if _, err := DecryptAESGCM(k1, enc, []byte("tenant:t2")); err != ErrInvalidCiphertext {
		t.Fatalf("expected ErrInvalidCiphertext on wrong AAD, got %v", err)
	}

	pub, priv, err := GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("GenerateEd25519KeyPair failed: %v", err)
	}
	edSig := SignEd25519(priv, payload)
	if !VerifyEd25519(pub, payload, edSig) {
		t.Fatal("VerifyEd25519 rejected valid signature")
	}
	if VerifyEd25519(pub, []byte("tampered"), edSig) {
		t.Fatal("VerifyEd25519 accepted tampered message")
	}
}
