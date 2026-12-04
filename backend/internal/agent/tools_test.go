package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scagent/backend/internal/model"
)

func TestReadOnlyToolsRestrictSourceWorkspace(t *testing.T) {
	t.Parallel()
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, "pom.xml"), []byte("<project>dependency</project>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "main.go"), []byte(strings.Repeat("vulnerable.Call()\n", 15)), 0o600); err != nil {
		t.Fatal(err)
	}
	tools := NewReadOnlyTools(nil, &model.ScanTask{ID: 1}, workspace)
	for _, test := range []struct{ name, arguments string }{{"read_manifest_snippet", `{"manifest_path":"../secret.txt"}`}, {"read_manifest_snippet", `{"manifest_path":"main.go"}`}, {"search_code_usage", `{"keyword":"secret","file_ext":".env"}`}, {"search_code_usage", `{"keyword":"["}`}, {"unknown_tool", `{}`}} {
		if _, err := tools.Execute(context.Background(), test.name, test.arguments); err == nil {
			t.Errorf("allowed %s %s", test.name, test.arguments)
		}
	}
	result, err := tools.Execute(context.Background(), "read_manifest_snippet", `{"manifest_path":"pom.xml"}`)
	if err != nil || !strings.Contains(result.(map[string]interface{})["snippet"].(string), "dependency") {
		t.Fatalf("valid manifest could not be read: %v %v", result, err)
	}
	found, err := tools.Execute(context.Background(), "search_code_usage", `{"keyword":"vulnerable\\.Call","file_ext":".go"}`)
	if err != nil {
		t.Fatal(err)
	}
	matches := found.(map[string]interface{})["matches"].([]map[string]interface{})
	if len(matches) != 10 {
		t.Fatalf("code evidence count = %d, want 10", len(matches))
	}
}

func TestReadManifestRejectsSymlinkEscape(t *testing.T) {
	workspace := t.TempDir()
	outside := filepath.Join(t.TempDir(), "pom.xml")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(workspace, "pom.xml")); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
	tools := NewReadOnlyTools(nil, &model.ScanTask{ID: 1}, workspace)
	if _, err := tools.Execute(context.Background(), "read_manifest_snippet", `{"manifest_path":"pom.xml"}`); err == nil {
		t.Fatal("symlink escaped the analysis workspace")
	}
}

func TestJavaSpecificToolsOnlySearchMainCodeAndSupportedConfig(t *testing.T) {
	workspace := t.TempDir()
	files := map[string]string{
		"src/main/java/demo/App.java":        "package demo;\nclass App { void run() { vulnerable.Call(); } }\n",
		"src/test/java/demo/AppTest.java":    "class AppTest { void run() { vulnerable.Call(); } }\n",
		"src/main/resources/application.yml": "security:\n  ldap-enabled: true\n",
		"src/main/resources/ignored.txt":     "ldap-enabled: true\n",
	}
	for name, content := range files {
		path := filepath.Join(workspace, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tools := NewReadOnlyTools(nil, &model.ScanTask{ID: 1}, workspace)
	code, err := tools.Execute(context.Background(), "search_java_code", `{"keyword":"vulnerable\\.Call","max_results":10}`)
	if err != nil {
		t.Fatal(err)
	}
	codeMatches := code.(map[string]interface{})["matches"].([]map[string]interface{})
	if len(codeMatches) != 1 || codeMatches[0]["file"] != "src/main/java/demo/App.java" {
		t.Fatalf("Java main-source restriction failed: %#v", codeMatches)
	}
	config, err := tools.Execute(context.Background(), "search_java_config", `{"keyword":"ldap-enabled","max_results":10}`)
	if err != nil {
		t.Fatal(err)
	}
	configMatches := config.(map[string]interface{})["matches"].([]map[string]interface{})
	if len(configMatches) != 1 || configMatches[0]["file"] != "src/main/resources/application.yml" {
		t.Fatalf("Java config restriction failed: %#v", configMatches)
	}
	if _, err := tools.Execute(context.Background(), "search_java_code", `{"keyword":"test","max_results":11}`); err == nil {
		t.Fatal("max_results above 10 was accepted")
	}
}
