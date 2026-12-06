package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"scagent/backend/internal/model"
)

func TestR3CargoComponentSearchUsesRustSourceSymbol(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "target"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "lib.rs"), []byte("use serde_json::Value;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "target", "ignored.rs"), []byte("use serde_json::Value;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tools := &ReadOnlyTools{workDir: root}
	result, err := tools.searchComponentSource(context.Background(), model.TaskComponent{Ecosystem: "cargo", Name: "serde-json"})
	if err != nil {
		t.Fatal(err)
	}
	matches := result.(map[string]interface{})["matches"].([]map[string]interface{})
	if len(matches) != 1 || matches[0]["file"] != "src/lib.rs" {
		t.Fatalf("Rust source symbol search failed: %#v", result)
	}
}
