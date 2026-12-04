package database

import "testing"

func TestPermissionSeeds(t *testing.T) {
	if got := len(permissionSeeds); got != 15 {
		t.Fatalf("permission count = %d, want 15", got)
	}
	seen := map[string]bool{}
	for _, permission := range permissionSeeds {
		if seen[permission.Code] {
			t.Fatalf("duplicate permission %s", permission.Code)
		}
		seen[permission.Code] = true
	}
	if got := len(allPermissionCodes()); got != 15 {
		t.Fatalf("super admin permission count = %d, want 15", got)
	}
	if got := len(permissionCodesExcept("role:manage")); got != 14 {
		t.Fatalf("security admin permission count = %d, want 14", got)
	}
}

func TestRandomPassword(t *testing.T) {
	first, second := randomPassword(), randomPassword()
	if first == second {
		t.Fatal("generated passwords must be unique")
	}
	if len(first) < 24 {
		t.Fatalf("generated password is too short: %d", len(first))
	}
}
