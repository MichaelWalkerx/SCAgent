package parser

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"scagent/backend/internal/scanner/parser/maven"
)

func makeJavaArchive(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for name, content := range entries {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestJavaArchivePomPropertiesAndNestedWAR(t *testing.T) {
	jar := makeJavaArchive(t, map[string]string{"META-INF/maven/com.example/demo/pom.properties": "groupId=com.example\nartifactId=demo\nversion=1.2.3\n"})
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "demo-1.2.3.jar"), jar, 0o600); err != nil {
		t.Fatal(err)
	}
	components, err := ParseDirectoryWithOptions(context.Background(), root, []string{"maven"}, DirectoryOptions{Maven: maven.ScanOptions{EnableMvnCLI: false, EnableDepsDev: false}})
	if err != nil {
		t.Fatal(err)
	}
	if len(components) != 1 || components[0].PURL != "pkg:maven/com.example/demo@1.2.3" || components[0].ResolutionSource != "JAR_MANIFEST" || components[0].Confidence != 1 {
		t.Fatalf("unexpected JAR components: %#v", components)
	}

	war := makeJavaArchive(t, map[string]string{"BOOT-INF/lib/demo-1.2.3.jar": string(jar)})
	nestedRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(nestedRoot, "application-2.0.war"), war, 0o600); err != nil {
		t.Fatal(err)
	}
	components, err = ParseDirectoryWithOptions(context.Background(), nestedRoot, []string{"maven"}, DirectoryOptions{Maven: maven.ScanOptions{EnableMvnCLI: false, EnableDepsDev: false}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, component := range components {
		if component.PURL == "pkg:maven/com.example/demo@1.2.3" && component.ManifestPath == "application-2.0.war!/BOOT-INF/lib/demo-1.2.3.jar" {
			found = true
		}
	}
	if !found {
		t.Fatalf("nested GAV not found: %#v", components)
	}
}

func TestJavaArchiveDepsDevSHA1Fallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("hash.type") != "SHA1" || r.URL.Query().Get("hash.value") == "" {
			t.Errorf("missing SHA-1 query: %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"versionKey":{"system":"MAVEN","name":"com.example:hashed","version":"2.0.0"}}]}`))
	}))
	defer server.Close()
	archive := makeJavaArchive(t, map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"})
	parser := NewJavaArchiveParser(JavaArchiveOptions{EnableDepsDev: true, DepsDevBaseURL: server.URL, HTTPClient: server.Client()})
	components, err := parser.parseArchive(context.Background(), archive, "unknown.jar", 0, &javaArchiveBudget{})
	if err != nil {
		t.Fatal(err)
	}
	if len(components) != 1 || components[0].Name != "com.example:hashed" || components[0].ResolutionSource != "JAR_DEPS_DEV" {
		t.Fatalf("deps.dev fallback failed: %#v", components)
	}
}

func TestJavaArchiveFilenameFallbackConfidence(t *testing.T) {
	archive := makeJavaArchive(t, map[string]string{"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\n"})
	parser := NewJavaArchiveParser(JavaArchiveOptions{EnableDepsDev: false})
	components, err := parser.parseArchive(context.Background(), archive, "legacy-sdk-2.4.0.jar", 0, &javaArchiveBudget{})
	if err != nil {
		t.Fatal(err)
	}
	if len(components) != 1 || components[0].Name != "legacy-sdk" || components[0].Version != "2.4.0" || components[0].Confidence != 0.6 || components[0].PURL != "" {
		t.Fatalf("unexpected low-confidence fallback: %#v", components)
	}
}
