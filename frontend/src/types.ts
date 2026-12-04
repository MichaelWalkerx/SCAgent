export type Permission = { id: number; code: string; name: string; module: string }
export type Role = { id: number; code: string; name: string; data_scope: string; description: string; is_system: boolean; permission_codes?: string[] }
export type Department = { id: number; parent_id: number; ancestors: string; name: string; code: string; sort_order: number; status: number; children?: Department[] }
export type User = { id: number; dept_id?: number; username: string; email: string; display_name: string; status?: number; department: Department; roles: Role[]; permissions?: string[]; role_ids?: number[]; last_login_at?: string; created_at?: string }
export type LoginResult = { access_token: string; refresh_token: string; user: User }
export type Page<T> = { items: T[]; total: number; page: number; page_size: number }
export type ScanTask = {
  id: number; task_no: string; name: string; source_type: 'UPLOAD' | 'GIT'; status: string; progress: number; error_message: string
  upload_file_name: string; upload_file_sha256: string; git_url: string; git_branch: string; git_commit_sha: string
  ecosystems: string[]; vuln_providers: string[]; enable_ai_triage: boolean; component_count: number
  vuln_total: number; vuln_critical: number; vuln_high: number; vuln_medium: number; vuln_low: number
  creator_name?: string; department_name?: string; ecosystem_distribution?: Record<string, number>
  created_at: string; updated_at: string; started_at?: string; finished_at?: string; sbom_cyclonedx?: unknown
}
export type TaskLog = { id: number; level: string; stage: string; message: string; created_at: string }
export type Component = { id: number; task_id: number; ecosystem: string; name: string; version: string; purl: string; license: string; is_direct: boolean; manifest_path: string; parent_purl: string; dependency_depth: number; scope: string; resolution_source: 'MVN_TREE' | 'STATIC_POM' | 'DEPS_DEV' | 'AI_INFERRED'; confidence: number; unresolved_reason: string; vulnerability_count?: number }
export type Vulnerability = { id: number; vuln_id: string; aliases: string[]; source: string; title: string; description: string; severity: string; cvss_score?: number; cvss_vector: string; cwe_ids: string[]; references_json: Array<{ url: string; type?: string } | string>; published_at?: string; modified_at?: string }
export type TaskVulnerability = { id: number; task_id: number; component_id: number; vulnerability_id: number; matched_provider: string; affected_range: string; fixed_version: string; severity: string; triage_status: string; triage_comment: string; triaged_at?: string; component: Component; vulnerability: Vulnerability; latest_ai?: AIAnalysis }
export type Evidence = { file: string; line: number; snippet: string; reason: string }
export type AIAnalysis = { id: number; task_id: number; task_vulnerability_id?: number; analysis_type: string; model_name: string; risk_verdict: string; confidence?: number; summary: string; remediation_plan: string; evidence: Evidence[]; prompt_tokens: number; completion_tokens: number; created_at: string }
export type AnalysisResult = { analysis: AIAnalysis; report: { risk_verdict: string; confidence: number; summary: string; remediation_plan: string; evidence: Evidence[] } }
export type GitConfig = { id: number; dept_id: number; created_by: number; name: string; auth_type: string; username: string; skip_tls_verify: boolean; has_secret: boolean; created_at: string }
export type Integration = { id?: number; provider_key: 'osv' | 'ghsa' | 'snyk' | 'llm' | 'proxy'; enabled: boolean; config_json: { base_url: string; org_id: string; model_name: string; timeout_sec: number; proxy_url?: string; proxy_username?: string; apply_vulnerability?: boolean; apply_ai?: boolean }; has_secret: boolean }
export type MatchedVulnerability = { vuln_id: string; aliases: string[]; source: string; title: string; description: string; severity: string; cvss_score?: number; cvss_vector: string; cwe_ids: string[]; references: Array<{ url: string; type?: string }>; affected_range: string; fixed_version: string }
export type AuditLog = { id: number; username: string; action: string; resource: string; resource_id: string; ip_address: string; detail_json: unknown; created_at: string }
export type Dashboard = { totals: { tasks: number; completed: number; running: number; components: number; critical: number; high: number; medium: number; low: number }; severity: Record<string, number>; languages: Array<{ ecosystem: string; count: number }>; top_components: Array<{ name: string; version: string; purl: string; ecosystem: string; critical: number; high: number; total: number }>; trend: Array<{ date: string; tasks: number; vulns: number; critical: number; high: number; medium: number; low: number }>; recent_tasks: ScanTask[]; generated_at: string; scope: string }
