package model

import (
	"sync"
	"testing"

	"gorm.io/gorm/schema"
)

func TestCommercialModelColumns(t *testing.T) {
	tests := []struct {
		model  interface{}
		table  string
		fields map[string]string
	}{
		{&TaskComponent{}, "task_components", map[string]string{"LicenseRisk": "license_risk", "HasInstallScript": "has_install_script"}},
		{&TaskVulnerability{}, "task_vulnerabilities", map[string]string{"IsMalware": "is_malware", "AssigneeID": "assignee_id", "DueDate": "due_date", "FixPRURL": "fix_pr_url"}},
		{&AIAnalysis{}, "ai_analyses", map[string]string{"CacheHit": "cache_hit"}},
		{&AIAnalysisCache{}, "ai_analysis_cache", map[string]string{"CacheKey": "cache_key", "EvidenceJSON": "evidence_json", "ExpiresAt": "expires_at"}},
		{&TriageKnowledge{}, "triage_knowledge", map[string]string{"PackageName": "package_name", "VerdictHint": "verdict_hint"}},
		{&WebhookConfig{}, "webhook_configs", map[string]string{"URLEncrypted": "url_encrypted", "TriggerEvents": "trigger_events"}},
		{&APIToken{}, "api_tokens", map[string]string{"TokenPrefix": "token_prefix", "TokenHash": "token_hash", "RevokedAt": "revoked_at"}},
	}
	for _, test := range tests {
		parsed, err := schema.Parse(test.model, &sync.Map{}, schema.NamingStrategy{})
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Table != test.table {
			t.Errorf("table = %s, expected %s", parsed.Table, test.table)
		}
		for name, column := range test.fields {
			field := parsed.LookUpField(name)
			if field == nil || field.DBName != column {
				t.Errorf("%s.%s maps to %#v, expected %s", test.table, name, field, column)
			}
		}
	}
}
