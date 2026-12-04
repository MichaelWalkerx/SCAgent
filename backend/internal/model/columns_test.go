package model

import (
	"strings"
	"sync"
	"testing"

	"gorm.io/gorm/schema"
)

func TestPersistedColumnsMatchPostgreSQLDDL(t *testing.T) {
	tests := []struct {
		model  interface{}
		table  string
		fields string
	}{
		{&Department{}, "departments", "ID:id ParentID:parent_id Ancestors:ancestors Name:name Code:code SortOrder:sort_order Status:status CreatedAt:created_at UpdatedAt:updated_at DeletedAt:deleted_at"},
		{&User{}, "users", "ID:id DeptID:dept_id Username:username Email:email DisplayName:display_name PasswordHash:password_hash Status:status LastLoginAt:last_login_at CreatedAt:created_at UpdatedAt:updated_at DeletedAt:deleted_at"},
		{&Role{}, "roles", "ID:id Code:code Name:name DataScope:data_scope Description:description IsSystem:is_system CreatedAt:created_at UpdatedAt:updated_at DeletedAt:deleted_at"},
		{&Permission{}, "permissions", "ID:id Code:code Name:name Module:module Description:description"},
		{&GitConfig{}, "git_configs", "ID:id DeptID:dept_id CreatedBy:created_by Name:name AuthType:auth_type Username:username SecretEncrypted:secret_encrypted PassphraseEnc:passphrase_enc SkipTLSVerify:skip_tls_verify CreatedAt:created_at UpdatedAt:updated_at DeletedAt:deleted_at"},
		{&ScanTask{}, "scan_tasks", "ID:id TaskNo:task_no Name:name DeptID:dept_id CreatedBy:created_by SourceType:source_type UploadFileName:upload_file_name UploadFilePath:upload_file_path UploadFileSHA256:upload_file_sha256 GitURL:git_url GitBranch:git_branch GitCommitSHA:git_commit_sha GitConfigID:git_config_id Ecosystems:ecosystems VulnProviders:vuln_providers EnableAITriage:enable_ai_triage Status:status Progress:progress ErrorMessage:error_message ComponentCount:component_count VulnTotal:vuln_total VulnCritical:vuln_critical VulnHigh:vuln_high VulnMedium:vuln_medium VulnLow:vuln_low SBOMCycloneDX:sbom_cyclonedx StartedAt:started_at FinishedAt:finished_at CreatedAt:created_at UpdatedAt:updated_at DeletedAt:deleted_at"},
		{&ScanTaskLog{}, "scan_task_logs", "ID:id TaskID:task_id Level:level Stage:stage Message:message CreatedAt:created_at"},
		{&TaskComponent{}, "task_components", "ID:id TaskID:task_id Ecosystem:ecosystem Name:name Version:version PURL:purl License:license IsDirect:is_direct ManifestPath:manifest_path ParentPURL:parent_purl DependencyDepth:dependency_depth Scope:scope ResolutionSource:resolution_source Confidence:confidence UnresolvedReason:unresolved_reason CreatedAt:created_at"},
		{&Vulnerability{}, "vulnerabilities", "ID:id VulnID:vuln_id Aliases:aliases Source:source Title:title Description:description Severity:severity CVSSScore:cvss_score CVSSVector:cvss_vector CWEIDs:cwe_ids ReferencesJSON:references_json PublishedAt:published_at ModifiedAt:modified_at RawPayload:raw_payload CachedAt:cached_at"},
		{&TaskVulnerability{}, "task_vulnerabilities", "ID:id TaskID:task_id ComponentID:component_id VulnerabilityID:vulnerability_id MatchedProvider:matched_provider AffectedRange:affected_range FixedVersion:fixed_version Severity:severity TriageStatus:triage_status TriageComment:triage_comment TriagedBy:triaged_by TriagedAt:triaged_at CreatedAt:created_at"},
		{&AIAnalysis{}, "ai_analyses", "ID:id TaskID:task_id TaskVulnerabilityID:task_vulnerability_id AnalysisType:analysis_type ModelName:model_name RiskVerdict:risk_verdict Confidence:confidence Summary:summary RemediationPlan:remediation_plan EvidenceJSON:evidence_json PromptTokens:prompt_tokens CompletionTokens:completion_tokens CreatedBy:created_by CreatedAt:created_at"},
		{&SystemIntegration{}, "system_integrations", "ID:id ProviderKey:provider_key Enabled:enabled ConfigJSON:config_json SecretEncrypted:secret_encrypted UpdatedBy:updated_by UpdatedAt:updated_at"},
		{&AuditLog{}, "audit_logs", "ID:id UserID:user_id Username:username Action:action Resource:resource ResourceID:resource_id IPAddress:ip_address DetailJSON:detail_json CreatedAt:created_at"},
	}
	for _, test := range tests {
		t.Run(test.table, func(t *testing.T) {
			parsed, err := schema.Parse(test.model, &sync.Map{}, schema.NamingStrategy{})
			if err != nil {
				t.Fatal(err)
			}
			if parsed.Table != test.table {
				t.Fatalf("table = %q, expected %q", parsed.Table, test.table)
			}
			for _, pair := range strings.Fields(test.fields) {
				name, column, found := strings.Cut(pair, ":")
				if !found {
					t.Fatalf("invalid test field %q", pair)
				}
				field := parsed.LookUpField(name)
				if field == nil || field.DBName != column {
					t.Errorf("%s maps to %#v, expected %s", name, field, column)
				}
			}
		})
	}
}
