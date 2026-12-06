package auth

import "testing"

func TestPersonalAccessTokenGeneration(t *testing.T) {
	raw, prefix, hash, err := GeneratePersonalAccessToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != len(PersonalAccessTokenPrefix)+64 || len(prefix) != 16 || len(hash) != 64 {
		t.Fatalf("invalid PAT lengths: raw=%d prefix=%d hash=%d", len(raw), len(prefix), len(hash))
	}
	if hash != HashPersonalAccessToken(raw) || raw == hash {
		t.Fatal("PAT hash is not deterministic or raw token was stored")
	}
	other, _, _, err := GeneratePersonalAccessToken()
	if err != nil || other == raw {
		t.Fatal("PAT generation is not random")
	}
}
