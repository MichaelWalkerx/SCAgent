package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
)

const PersonalAccessTokenPrefix = "sca_pat_"

func GeneratePersonalAccessToken() (rawToken, prefix, hash string, err error) {
	bytes := make([]byte, 32)
	if _, err = rand.Read(bytes); err != nil {
		return "", "", "", err
	}
	rawToken = PersonalAccessTokenPrefix + hex.EncodeToString(bytes)
	prefix = rawToken[:16]
	hash = HashPersonalAccessToken(rawToken)
	return rawToken, prefix, hash, nil
}

func HashPersonalAccessToken(rawToken string) string {
	digest := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(digest[:])
}
