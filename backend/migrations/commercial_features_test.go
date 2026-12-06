package migrations

import (
	"strings"
	"testing"
)

func TestCommercialFeaturesMigration(t *testing.T) {
	content, err := files.ReadFile("003_commercial_features.sql")
	if err != nil {
		t.Fatal(err)
	}
	text := string(content)
	for _, expected := range []string{
		"license_risk", "has_install_script", "is_malware", "assignee_id", "due_date", "fix_pr_url", "cache_hit",
		"ai_analysis_cache", "triage_knowledge", "webhook_configs", "api_tokens", "idx_task_components_name_ver",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("commercial migration missing %s", expected)
		}
	}
	if strings.Contains(text, "BEGIN;") || strings.Contains(text, "COMMIT;") {
		t.Fatal("transaction boundaries belong to the migration runner")
	}
}
