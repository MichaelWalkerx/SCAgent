package matcher

import (
	"encoding/json"
	"testing"
)

func TestLookupResponseUsesFrontendJSONFields(t *testing.T) {
	t.Parallel()
	score := 9.8
	encoded, err := json.Marshal(map[string]interface{}{
		"component": PackageRef{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
		"merged": []MatchedVuln{{
			VulnID: "GHSA-jf85-cpcp-j695", Source: "osv", Title: "Prototype pollution",
			Severity: "CRITICAL", CVSSScore: &score, AffectedRange: "< 4.17.21", FixedVersion: "4.17.21",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Component struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
			Version   string `json:"version"`
		} `json:"component"`
		Merged []struct {
			VulnID        string   `json:"vuln_id"`
			Source        string   `json:"source"`
			Severity      string   `json:"severity"`
			CVSSScore     *float64 `json:"cvss_score"`
			AffectedRange string   `json:"affected_range"`
			FixedVersion  string   `json:"fixed_version"`
		} `json:"merged"`
	}
	if err := json.Unmarshal(encoded, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Component.Name != "lodash" || payload.Component.Ecosystem != "npm" || payload.Component.Version != "4.17.20" {
		t.Fatalf("component fields lost in JSON: %s", encoded)
	}
	if len(payload.Merged) != 1 || payload.Merged[0].VulnID != "GHSA-jf85-cpcp-j695" || payload.Merged[0].Source != "osv" || payload.Merged[0].CVSSScore == nil || *payload.Merged[0].CVSSScore != score || payload.Merged[0].FixedVersion != "4.17.21" {
		t.Fatalf("vulnerability fields lost in JSON: %s", encoded)
	}
}
