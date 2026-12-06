package rust

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"scagent/backend/internal/scanner/parser/component"
)

func TestR1WorkspaceLockRestoresExternalGraph(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeRustFixture(t, root, "Cargo.toml", `[package]
name = "app"
version = "0.1.0"
[dependencies]
serde = "1.0.210"
`)
	writeRustFixture(t, root, "Cargo.lock", `version = 3
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde", "syn 2.0.79 (registry+https://github.com/rust-lang/crates.io-index)"]
[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["serde_derive"]
[[package]]
name = "serde_derive"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "syn"
version = "2.0.79"
source = "registry+https://github.com/rust-lang/crates.io-index"
`)
	components, err := NewScanner(ScanOptions{}).Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(components) != 3 {
		t.Fatalf("local workspace crate must be excluded: %#v", components)
	}
	byName := map[string]component.Component{}
	for _, item := range components {
		byName[item.Name] = item
		if item.PURL == "" || item.ResolutionSource != "LOCKFILE" || item.Confidence != 1 {
			t.Errorf("invalid lock component: %#v", item)
		}
	}
	if _, found := byName["app"]; found {
		t.Fatal("local app crate was reported")
	}
	if !byName["serde"].IsDirect || !byName["syn"].IsDirect || byName["syn"].PURL != "pkg:cargo/syn@2.0.79" {
		t.Fatalf("direct dependencies not restored: %#v", byName)
	}
	if byName["serde_derive"].IsDirect || byName["serde_derive"].ParentPURL != "pkg:cargo/serde@1.0.210" || byName["serde_derive"].DependencyDepth != 2 {
		t.Fatalf("dependency edge not restored: %#v", byName["serde_derive"])
	}
}

func TestR2WorkspaceInheritanceRenameAndDepsDev(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v3/systems/cargo/packages/log/versions/0.4.22:dependencies" {
			t.Errorf("unexpected deps.dev path: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"nodes":[{"versionKey":{"system":"cargo","name":"log","version":"0.4.22"},"relation":"SELF"},{"versionKey":{"system":"cargo","name":"serde","version":"1.0.210"},"relation":"DIRECT"}],"edges":[{"fromNode":0,"toNode":1}]}`)
	}))
	defer server.Close()
	root := t.TempDir()
	writeRustFixture(t, root, "Cargo.toml", `[workspace]
members = []
[workspace.dependencies]
my_log = { package = "log", version = "0.4.22" }
[dependencies]
my_log = { workspace = true }
`)
	components, err := NewScanner(ScanOptions{EnableDepsDev: true, DepsDevBaseURL: server.URL + "/v3", HTTPClient: server.Client()}).Scan(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]component.Component{}
	for _, item := range components {
		byName[item.Name] = item
	}
	if _, found := byName["my_log"]; found {
		t.Fatal("renamed dependency key must not replace the real package name")
	}
	if !byName["log"].IsDirect || byName["log"].PURL != "pkg:cargo/log@0.4.22" {
		t.Fatalf("workspace dependency not resolved: %#v", components)
	}
	if byName["serde"].ResolutionSource != "DEPS_DEV" || byName["serde"].ParentPURL != "pkg:cargo/log@0.4.22" || byName["serde"].DependencyDepth != 2 {
		t.Fatalf("transitive dependency not expanded: %#v", byName["serde"])
	}
}

func TestR3RustSourceSymbol(t *testing.T) {
	t.Parallel()
	if got := SourceSymbol("serde-json"); got != "serde_json" {
		t.Fatalf("SourceSymbol = %q", got)
	}
}

func writeRustFixture(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
