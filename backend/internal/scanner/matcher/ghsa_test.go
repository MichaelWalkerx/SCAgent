package matcher

import (
	"encoding/json"
	"testing"
)

func TestGHSAAdvisoryAcceptsFlexibleResponseShapes(t *testing.T) {
	input := `{
		"ghsa_id":"GHSA-35jh-r3h4-6jhm",
		"cve_id":"CVE-2021-23337",
		"summary":"Command Injection in lodash",
		"severity":"high",
		"references":[
			"https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
			{"url":"https://nvd.nist.gov/vuln/detail/CVE-2021-23337"}
		],
		"vulnerabilities":[
			{"vulnerable_version_range":"<4.17.21","first_patched_version":"4.17.21"},
			{"vulnerable_version_range":">=4.0.0, <4.18.0","first_patched_version":{"identifier":"4.18.0"}}
		],
		"published_at":"2021-05-06T16:05:51Z",
		"updated_at":"2026-01-01T00:00:00Z"
	}`
	var advisory ghsaAdvisory
	if err := json.Unmarshal([]byte(input), &advisory); err != nil {
		t.Fatalf("unmarshal flexible GHSA response: %v", err)
	}
	result := convertGHSA(advisory)
	if len(result.References) != 2 {
		t.Fatalf("reference count = %d, want 2", len(result.References))
	}
	if result.References[0].URL != "https://github.com/advisories/GHSA-35jh-r3h4-6jhm" || result.References[1].URL != "https://nvd.nist.gov/vuln/detail/CVE-2021-23337" {
		t.Fatalf("unexpected references: %#v", result.References)
	}
	if result.FixedVersion != "4.17.21" {
		t.Fatalf("fixed version = %q, want 4.17.21", result.FixedVersion)
	}
}
