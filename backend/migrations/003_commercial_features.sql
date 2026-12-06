ALTER TABLE task_components
    ADD COLUMN IF NOT EXISTS license_risk VARCHAR(32) NOT NULL DEFAULT 'UNKNOWN',
    ADD COLUMN IF NOT EXISTS has_install_script BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_task_components_name_ver ON task_components(ecosystem, name, version);
CREATE INDEX IF NOT EXISTS idx_task_components_lic_risk ON task_components(task_id, license_risk);

ALTER TABLE task_vulnerabilities
    ADD COLUMN IF NOT EXISTS is_malware BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS assignee_id BIGINT REFERENCES users(id),
    ADD COLUMN IF NOT EXISTS due_date TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS fix_pr_url VARCHAR(512) DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_task_vulns_assignee ON task_vulnerabilities(assignee_id, triage_status);

ALTER TABLE ai_analyses
    ADD COLUMN IF NOT EXISTS cache_hit BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS ai_analysis_cache (
    id BIGSERIAL PRIMARY KEY,
    cache_key VARCHAR(64) NOT NULL UNIQUE,
    model_name VARCHAR(128) NOT NULL,
    risk_verdict VARCHAR(32) NOT NULL,
    confidence NUMERIC(3,2) NOT NULL,
    summary TEXT NOT NULL,
    remediation_plan TEXT DEFAULT '',
    evidence_json JSONB NOT NULL DEFAULT '[]',
    hit_count INT NOT NULL DEFAULT 1,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ai_analysis_cache_lookup ON ai_analysis_cache(cache_key, model_name, expires_at);

CREATE TABLE IF NOT EXISTS triage_knowledge (
    id BIGSERIAL PRIMARY KEY,
    dept_id BIGINT NOT NULL REFERENCES departments(id),
    vuln_id VARCHAR(64) DEFAULT '',
    package_name VARCHAR(255) NOT NULL,
    verdict_hint VARCHAR(32) NOT NULL,
    rationale TEXT NOT NULL,
    created_by BIGINT REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_triage_knowledge_pkg ON triage_knowledge(package_name, vuln_id) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS webhook_configs (
    id BIGSERIAL PRIMARY KEY,
    dept_id BIGINT NOT NULL REFERENCES departments(id),
    name VARCHAR(128) NOT NULL,
    channel_type VARCHAR(32) NOT NULL,
    url_encrypted TEXT NOT NULL,
    secret_encrypted TEXT DEFAULT '',
    trigger_events JSONB NOT NULL DEFAULT '["SCAN_COMPLETED","CRITICAL_REACHABLE"]',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by BIGINT REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_webhook_configs_dept ON webhook_configs(dept_id, enabled);

CREATE TABLE IF NOT EXISTS api_tokens (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name VARCHAR(128) NOT NULL,
    token_prefix VARCHAR(16) NOT NULL,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id, revoked_at);

CREATE INDEX IF NOT EXISTS idx_ai_analyses_usage ON ai_analyses(created_at, task_id, cache_hit);
