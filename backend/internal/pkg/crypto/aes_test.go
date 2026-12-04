package crypto

import "testing"

const testKey = "0123456789abcdef0123456789abcdef"

func TestEncryptDecryptRoundTrip(t *testing.T) {
	secret := "private-token\nwith-second-line"
	first, err := Encrypt(secret, testKey)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Encrypt(secret, testKey)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("encryption must use a random nonce")
	}
	plaintext, err := Decrypt(first, testKey)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext != secret {
		t.Fatalf("got %q, want %q", plaintext, secret)
	}
}

func TestDecryptRejectsTampering(t *testing.T) {
	encoded, err := Encrypt("token", testKey)
	if err != nil {
		t.Fatal(err)
	}
	tampered := []byte(encoded)
	if tampered[len(tampered)-1] == 'A' {
		tampered[len(tampered)-1] = 'B'
	} else {
		tampered[len(tampered)-1] = 'A'
	}
	if _, err := Decrypt(string(tampered), testKey); err == nil {
		t.Fatal("expected authentication error")
	}
}

func TestInvalidKey(t *testing.T) {
	if _, err := Encrypt("token", "short"); !errorsIs(err, ErrInvalidKey) {
		t.Fatalf("got %v, want ErrInvalidKey", err)
	}
}

func errorsIs(err, target error) bool {
	return err != nil && (err == target || err.Error() == target.Error())
}
