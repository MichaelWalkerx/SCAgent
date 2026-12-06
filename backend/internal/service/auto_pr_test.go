package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFixBranchName(t *testing.T) {
	branch := FixBranchName("CVE-2026-0001", time.Date(2026, 12, 4, 22, 0, 0, 0, time.UTC))
	if branch != "scagent/fix-cve-2026-0001-261204220000" {
		t.Fatalf("unexpected branch: %s", branch)
	}
}

func TestUpgradePOMExactDependency(t *testing.T) {
	original := []byte(`<project><dependencies><dependency><groupId>demo</groupId><artifactId>safe</artifactId><version>1.0.0</version></dependency><dependency><groupId>demo</groupId><artifactId>target</artifactId><version>1.0.0</version></dependency></dependencies></project>`)
	updated, err := UpgradeManifest(original, "pom.xml", "demo:target", "1.0.0", "2.0.0")
	if err != nil {
		t.Fatal(err)
	}
	text := string(updated)
	if !strings.Contains(text, "<artifactId>target</artifactId><version>2.0.0</version>") || !strings.Contains(text, "<artifactId>safe</artifactId><version>1.0.0</version>") {
		t.Fatalf("unexpected POM update: %s", text)
	}
}

func TestUpgradePackageJSON(t *testing.T) {
	original := []byte("{\n  \"dependencies\": {\n    \"lodash\": \"4.17.20\"\n  }\n}\n")
	updated, err := UpgradeManifest(original, "package.json", "lodash", "4.17.20", "4.17.21")
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]map[string]string
	if err := json.Unmarshal(updated, &manifest); err != nil || manifest["dependencies"]["lodash"] != "4.17.21" {
		t.Fatalf("invalid update: %s, error=%v", updated, err)
	}
	if !strings.Contains(string(updated), "\n  \"dependencies\"") {
		t.Fatal("package.json formatting was unnecessarily rewritten")
	}
}

func TestCreatePullRequestPlatforms(t *testing.T) {
	for _, platform := range []string{"github", "gitlab", "gitee"} {
		t.Run(platform, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Errorf("method = %s", r.Method)
				}
				var body map[string]interface{}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{"html_url": "https://example.test/pr/1", "web_url": "https://example.test/pr/1"})
			}))
			defer server.Close()
			service := NewAutoPRService(nil, nil, "", t.TempDir())
			service.APIBaseURLs[platform] = server.URL
			repositoryURL := map[string]string{"github": "https://github.com/acme/repo.git", "gitlab": "https://gitlab.com/acme/repo.git", "gitee": "https://gitee.com/acme/repo.git"}[platform]
			prURL, err := service.createPullRequest(context.Background(), repositoryURL, "test-token", "scagent/fix-test", "main", "Security fix", "Description")
			if err != nil || prURL != "https://example.test/pr/1" {
				t.Fatalf("PR URL = %q, error = %v", prURL, err)
			}
		})
	}
}
