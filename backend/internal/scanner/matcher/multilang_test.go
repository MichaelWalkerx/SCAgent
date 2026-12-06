package matcher

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"scagent/backend/internal/model"
)

func TestC3OSVEcosystemAndCommitMapping(t *testing.T) {
	t.Parallel()
	var mutex sync.Mutex
	queries := []map[string]interface{}{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Queries []map[string]interface{} `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		mutex.Lock()
		queries = append(queries, request.Queries...)
		mutex.Unlock()
		results := make([]map[string]interface{}, len(request.Queries))
		for index := range results {
			results[index] = map[string]interface{}{}
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"results": results})
	}))
	defer server.Close()
	provider := NewOSVProvider(server.URL)
	components := []model.TaskComponent{
		{Ecosystem: "cargo", Name: "serde", Version: "1.0.0", PURL: "pkg:cargo/serde@1.0.0"},
		{Ecosystem: "nuget", Name: "Newtonsoft.Json", Version: "13.0.3", PURL: "pkg:nuget/Newtonsoft.Json@13.0.3"},
		{Ecosystem: "generic", Name: "unknown", PURL: "pkg:generic/unknown@1.0.0"},
	}
	if _, err := provider.MatchBatch(context.Background(), components); err != nil {
		t.Fatal(err)
	}
	commit := "0123456789abcdef0123456789abcdef01234567"
	if _, err := provider.MatchBatch(context.Background(), []model.TaskComponent{{Ecosystem: "generic", Name: "openssl", GitCommit: commit}}); err != nil {
		t.Fatal(err)
	}
	mutex.Lock()
	defer mutex.Unlock()
	if len(queries) != 3 {
		t.Fatalf("unsupported generic package must be skipped and commit queried: %#v", queries)
	}
	for index, expected := range []string{"crates.io", "NuGet"} {
		packageInfo := queries[index]["package"].(map[string]interface{})
		if packageInfo["ecosystem"] != expected {
			t.Errorf("OSV ecosystem = %#v, want %s", packageInfo, expected)
		}
	}
	if queries[2]["commit"] != commit {
		t.Fatalf("commit query missing: %#v", queries[2])
	}
}

func TestC3GHSAMappingAndUnsupportedSkip(t *testing.T) {
	t.Parallel()
	ecosystems := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("type") == "reviewed" {
			ecosystems = append(ecosystems, r.URL.Query().Get("ecosystem"))
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()
	provider := NewGHSAProvider(server.URL, "token")
	components := []model.TaskComponent{
		{Ecosystem: "cargo", Name: "serde", Version: "1.0.0", PURL: "pkg:cargo/serde@1.0.0"},
		{Ecosystem: "nuget", Name: "Newtonsoft.Json", Version: "13.0.3", PURL: "pkg:nuget/Newtonsoft.Json@13.0.3"},
		{Ecosystem: "conan", Name: "zlib", Version: "1.3.1", PURL: "pkg:conan/zlib@1.3.1"},
		{Ecosystem: "generic", Name: "curl", Version: "8.0.0", PURL: "pkg:generic/curl@8.0.0"},
	}
	if _, err := provider.MatchBatch(context.Background(), components); err != nil {
		t.Fatal(err)
	}
	if strings.Join(ecosystems, ",") != "rust,nuget" {
		t.Fatalf("unexpected GHSA requests: %#v", ecosystems)
	}
	if provider.Supports("conan") || provider.Supports("generic") || !provider.Supports("cargo") || !provider.Supports("nuget") {
		t.Fatal("GHSA capability mapping is inconsistent")
	}
}

func TestC3SnykPassesThroughNewPURLTypes(t *testing.T) {
	t.Parallel()
	requests := []string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.RequestURI)
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer server.Close()
	provider := NewSnykProvider(server.URL, "org", "token")
	for _, purl := range []string{"pkg:cargo/serde@1.0.0", "pkg:nuget/Newtonsoft.Json@13.0.3", "pkg:conan/zlib@1.3.1", "pkg:generic/curl@8.0.0"} {
		if _, err := provider.QueryOne(context.Background(), purl); err != nil {
			t.Fatal(err)
		}
		encoded := url.QueryEscape(purl)
		if !strings.Contains(requests[len(requests)-1], encoded) {
			t.Errorf("Snyk request %q does not contain %q", requests[len(requests)-1], encoded)
		}
	}
}

func TestParsePURLSupportsNewEcosystems(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ purl, ecosystem, name string }{
		{"pkg:cargo/serde@1.0.0", "cargo", "serde"},
		{"pkg:nuget/Newtonsoft.Json@13.0.3", "nuget", "Newtonsoft.Json"},
		{"pkg:conan/zlib@1.3.1", "conan", "zlib"},
		{"pkg:generic/curl@8.0.0", "generic", "curl"},
	} {
		parsed, err := ParsePURL(test.purl)
		if err != nil || parsed.Ecosystem != test.ecosystem || parsed.Name != test.name {
			t.Errorf("ParsePURL(%q) = %+v, %v", test.purl, parsed, err)
		}
	}
}

func Example_componentMatchKey() {
	fmt.Println(componentMatchKey(model.TaskComponent{GitCommit: "0123456789abcdef0123456789abcdef01234567"}))
	// Output: commit:0123456789abcdef0123456789abcdef01234567
}
