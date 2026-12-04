package auth

import (
	"testing"
	"time"
)

const testSecret = "0123456789abcdef0123456789abcdef"

func TestTokenPairValidation(t *testing.T) {
	manager := NewTokenManager(testSecret, time.Hour, 24*time.Hour)
	pair, err := manager.GeneratePair(42)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := manager.Validate(pair.AccessToken, AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims.UserID != 42 || claims.TokenType != AccessToken {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if _, err := manager.Validate(pair.RefreshToken, AccessToken); err == nil {
		t.Fatal("refresh token must not authenticate as access token")
	}
	if _, err := manager.Validate(pair.AccessToken+"tampered", AccessToken); err == nil {
		t.Fatal("tampered token must be rejected")
	}
}

func TestExpiredToken(t *testing.T) {
	manager := NewTokenManager(testSecret, -time.Hour, time.Hour)
	pair, err := manager.GeneratePair(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Validate(pair.AccessToken, AccessToken); err == nil {
		t.Fatal("expired token must be rejected")
	}
}
