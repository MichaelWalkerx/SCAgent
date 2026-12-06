package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"scagent/backend/internal/model"
)

func TestAnalysisCacheKeyAndFingerprintStability(t *testing.T) {
	workspace := t.TempDir()
	manifest := filepath.Join(workspace, "package.json")
	if err := os.WriteFile(manifest, []byte(`{"dependencies":{"lodash":"4.17.20"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tools := NewReadOnlyTools(nil, &model.ScanTask{ID: 1}, workspace)
	component := model.TaskComponent{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20", ManifestPath: "package.json"}
	first := BuildCodeFingerprint(context.Background(), tools, component)
	second := BuildCodeFingerprint(context.Background(), tools, component)
	if first == "" || first != second {
		t.Fatalf("fingerprint is not stable: %q vs %q", first, second)
	}
	keyA := AnalysisCacheKey("CVE-2021-23337", component.PURL, first)
	keyB := AnalysisCacheKey("CVE-2021-23337", component.PURL, second)
	if len(keyA) != 64 || keyA != keyB {
		t.Fatalf("cache key mismatch: %s vs %s", keyA, keyB)
	}
	if err := os.WriteFile(manifest, []byte(`{"dependencies":{"lodash":"4.17.21"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	changed := BuildCodeFingerprint(context.Background(), tools, component)
	if changed == first {
		t.Fatal("fingerprint did not change with the normalized evidence")
	}
}
