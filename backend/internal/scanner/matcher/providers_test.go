package matcher

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scagent/backend/internal/model"
)

func TestOSVBatchDetailsAndPagination(t *testing.T) {
	t.Parallel()
	var batchCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			batchCalls.Add(1)
			var request struct {
				Queries []struct {
					Package struct {
						PURL string `json:"purl"`
					} `json:"package"`
					PageToken string `json:"page_token"`
				} `json:"queries"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
			}
			w.Header().Set("Content-Type", "application/json")
			if len(request.Queries) == 2 {
				_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-one","modified":"2024-01-01T00:00:00Z"}],"next_page_token":"next"},{"vulns":[]}]}`))
				return
			}
			if len(request.Queries) == 1 && request.Queries[0].PageToken == "next" && request.Queries[0].Package.PURL == "pkg:npm/a@1.0.0" {
				_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-two","modified":"2024-01-01T00:00:00Z"}]}]}`))
				return
			}
			t.Errorf("unexpected pagination request: %#v", request)
		case "/v1/vulns/GHSA-one", "/v1/vulns/GHSA-two":
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"id": id, "aliases": []string{"CVE-2024-12345"}, "summary": "Test vulnerability", "details": "Vulnerable package behavior", "severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}, "affected": []map[string]interface{}{{"package": map[string]string{"purl": "pkg:npm/a"}, "ranges": []map[string]interface{}{{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}, {"fixed": "1.0.1"}}}}}}, "references": []map[string]string{{"type": "ADVISORY", "url": "https://example.com/advisory"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	provider := NewOSVProvider(server.URL)
	result, err := provider.MatchBatch(context.Background(), []model.TaskComponent{{Ecosystem: "npm", Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0"}, {Ecosystem: "npm", Name: "b", Version: "1.0.0", PURL: "pkg:npm/b@1.0.0"}})
	if err != nil {
		t.Fatal(err)
	}
	if batchCalls.Load() != 2 || len(result["pkg:npm/a@1.0.0"]) != 2 {
		t.Fatalf("pagination result mismatch: %#v", result)
	}
	vulnerability := result["pkg:npm/a@1.0.0"][0]
	if vulnerability.VulnID != "CVE-2024-12345" || vulnerability.FixedVersion != "1.0.1" || vulnerability.CVSSScore == nil || *vulnerability.CVSSScore != 9.8 {
		t.Fatalf("unexpected OSV details: %#v", vulnerability)
	}
}

func TestGHSAQueryMapping(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ecosystem") != "pip" || r.URL.Query().Get("affects") != "django@4.2.7" {
			t.Errorf("unexpected GHSA filters: %s", r.URL.RawQuery)
		}
		if r.URL.Query().Get("type") == "malware" {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		_, _ = w.Write([]byte(`[{"ghsa_id":"GHSA-abcd-efgh-ijkl","cve_id":"CVE-2024-10001","summary":"Django issue","description":"Advisory details","severity":"high","cvss":{"score":8.1,"vector_string":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},"cwes":[{"cwe_id":"CWE-89"}],"vulnerabilities":[{"vulnerable_version_range":">= 4.2, < 4.2.8","first_patched_version":{"identifier":"4.2.8"}}]}]`))
	}))
	defer server.Close()
	provider := NewGHSAProvider(server.URL, "token")
	matches, err := provider.QueryOne(context.Background(), "pypi", "django", "4.2.7")
	if err != nil || len(matches) != 1 {
		t.Fatalf("GHSA query failed: %#v %v", matches, err)
	}
	if matches[0].VulnID != "CVE-2024-10001" || matches[0].FixedVersion != "4.2.8" || matches[0].Severity != "HIGH" {
		t.Fatalf("unexpected GHSA result: %#v", matches[0])
	}
}

func TestSnykPURLEncodingAndResponse(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.RequestURI, "pkg%3Anpm%2Flodash%404.17.20") || r.Header.Get("Authorization") != "token test-token" {
			t.Errorf("incorrect Snyk request: %s", r.RequestURI)
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"SNYK-JS-LODASH-123","attributes":{"title":"Prototype pollution","description":"Issue","effective_severity_level":"high","cvss_score":7.4,"problems":[{"id":"CVE-2020-8203"}],"references":[{"url":"https://example.com/snyk"}],"coordinates":[{"remedies":[{"version":"4.17.21"}],"representation":"<4.17.21"}]}}]}`))
	}))
	defer server.Close()
	provider := NewSnykProvider(server.URL, "org", "test-token")
	matches, err := provider.QueryOne(context.Background(), "pkg:npm/lodash@4.17.20")
	if err != nil || len(matches) != 1 {
		t.Fatalf("Snyk query failed: %#v %v", matches, err)
	}
	if matches[0].VulnID != "CVE-2020-8203" || matches[0].FixedVersion != "4.17.21" {
		t.Fatalf("unexpected Snyk result: %#v", matches[0])
	}
}

func TestProviderRetriesRateLimit(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"results":[]}`))
	}))
	defer server.Close()
	provider := NewOSVProvider(server.URL)
	provider.client.backoff = time.Millisecond
	if _, err := provider.MatchBatch(context.Background(), []model.TaskComponent{{PURL: "pkg:npm/a@1.0.0"}}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected one retry, got %d calls", calls.Load())
	}
}

func TestCVSSAndAliasMerge(t *testing.T) {
	t.Parallel()
	score := CVSSv3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	if score == nil || *score != 9.8 {
		t.Fatalf("unexpected CVSS score: %v", score)
	}
	high := 8.1
	merged := MergeVulnerabilities([]MatchedVuln{{VulnID: "GHSA-abcd", Aliases: []string{"CVE-2024-1234"}, Source: "ghsa", Severity: "HIGH", CVSSScore: &high, FixedVersion: "2.0.0"}, {VulnID: "CVE-2024-1234", Source: "osv", Description: "more complete description", Severity: "CRITICAL", FixedVersion: "1.0.1"}})
	if len(merged) != 1 || merged[0].VulnID != "CVE-2024-1234" || merged[0].FixedVersion != "1.0.1" || merged[0].CVSSScore == nil || merged[0].Description == "" {
		t.Fatalf("unexpected merged result: %#v", merged)
	}
}

func TestParsePURL(t *testing.T) {
	t.Parallel()
	ref, err := ParsePURL("pkg:npm/%40babel/core@7.23.0")
	if err != nil || ref.Name != "@babel/core" || ref.Version != "7.23.0" {
		t.Fatalf("unexpected scoped PURL: %#v, %v", ref, err)
	}
	ref, err = ParsePURL("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
	if err != nil || ref.Name != "org.apache.logging.log4j:log4j-core" {
		t.Fatalf("unexpected Maven PURL: %#v, %v", ref, err)
	}
	if _, err := ParsePURL("file:///etc/passwd"); err == nil {
		t.Fatal("invalid PURL must be rejected")
	}
}
