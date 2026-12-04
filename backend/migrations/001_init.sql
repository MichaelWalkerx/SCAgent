CREATE TABLE IF NOT EXISTS departments (
    id          BIGSERIAL PRIMARY KEY,
    parent_id   BIGINT NOT NULL DEFAULT 0,
    ancestors   VARCHAR(512) NOT NULL DEFAULT '0',
    name        VARCHAR(128) NOT NULL,
    code        VARCHAR(64)  NOT NULL UNIQUE,
    sort_order  INT NOT NULL DEFAULT 0,
    status      SMALLINT NOT NULL DEFAULT 1,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_departments_parent ON departments(parent_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_departments_ancestors ON departments(ancestors varchar_pattern_ops) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS users (
    id            BIGSERIAL PRIMARY KEY,
    dept_id       BIGINT NOT NULL REFERENCES departments(id),
    username      VARCHAR(64)  NOT NULL UNIQUE,
    email         VARCHAR(128) NOT NULL UNIQUE,
    display_name  VARCHAR(128) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    status        SMALLINT NOT NULL DEFAULT 1,
    last_login_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_users_dept_id ON users(dept_id) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS roles (
    id          BIGSERIAL PRIMARY KEY,
    code        VARCHAR(64)  NOT NULL UNIQUE,
    name        VARCHAR(128) NOT NULL,
    data_scope  VARCHAR(32)  NOT NULL DEFAULT 'DEPT_ONLY' CHECK (data_scope IN ('ALL','DEPT_AND_CHILD','DEPT_ONLY','SELF_ONLY')),
    description VARCHAR(255) DEFAULT '',
    is_system   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at  TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS permissions (
    id          BIGSERIAL PRIMARY KEY,
    code        VARCHAR(64)  NOT NULL UNIQUE,
    name        VARCHAR(128) NOT NULL,
    module      VARCHAR(64)  NOT NULL,
    description VARCHAR(255) DEFAULT ''
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id BIGINT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id       BIGINT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id BIGINT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS git_configs (
    id                BIGSERIAL PRIMARY KEY,
    dept_id           BIGINT NOT NULL REFERENCES departments(id),
    created_by        BIGINT NOT NULL REFERENCES users(id),
    name              VARCHAR(128) NOT NULL,
    auth_type         VARCHAR(32)  NOT NULL CHECK (auth_type IN ('NONE','HTTP_TOKEN','HTTP_BASIC','SSH_KEY')),
    username          VARCHAR(128) DEFAULT '',
    secret_encrypted  TEXT DEFAULT '',
    passphrase_enc    TEXT DEFAULT '',
    skip_tls_verify   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at        TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_git_configs_dept ON git_configs(dept_id) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS scan_tasks (
    id                 BIGSERIAL PRIMARY KEY,
    task_no            VARCHAR(64)  NOT NULL UNIQUE,
    name               VARCHAR(255) NOT NULL,
    dept_id            BIGINT NOT NULL REFERENCES departments(id),
    created_by         BIGINT NOT NULL REFERENCES users(id),
    source_type        VARCHAR(32)  NOT NULL CHECK (source_type IN ('UPLOAD','GIT')),
    upload_file_name   VARCHAR(255) DEFAULT '',
    upload_file_path   VARCHAR(512) DEFAULT '',
    upload_file_sha256 VARCHAR(64) DEFAULT '',
    git_url            VARCHAR(512) DEFAULT '',
    git_branch         VARCHAR(128) DEFAULT 'main',
    git_commit_sha     VARCHAR(64)  DEFAULT '',
    git_config_id      BIGINT REFERENCES git_configs(id),
    ecosystems         JSONB NOT NULL DEFAULT '["java","python","php","go","npm"]',
    vuln_providers     JSONB NOT NULL DEFAULT '["osv"]',
    enable_ai_triage   BOOLEAN NOT NULL DEFAULT FALSE,
    status             VARCHAR(32)  NOT NULL DEFAULT 'PENDING',
    progress           SMALLINT NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
    error_message      TEXT DEFAULT '',
    component_count    INT NOT NULL DEFAULT 0,
    vuln_total         INT NOT NULL DEFAULT 0,
    vuln_critical      INT NOT NULL DEFAULT 0,
    vuln_high          INT NOT NULL DEFAULT 0,
    vuln_medium        INT NOT NULL DEFAULT 0,
    vuln_low           INT NOT NULL DEFAULT 0,
    sbom_cyclonedx     JSONB,
    started_at         TIMESTAMPTZ,
    finished_at        TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at         TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_scan_tasks_dept_status ON scan_tasks(dept_id, status, created_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_scan_tasks_creator ON scan_tasks(created_by, created_at DESC) WHERE deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS scan_task_logs (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    level      VARCHAR(16) NOT NULL DEFAULT 'INFO',
    stage      VARCHAR(32) NOT NULL,
    message    TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_task_logs_task_id ON scan_task_logs(task_id, id ASC);

CREATE TABLE IF NOT EXISTS task_components (
    id                BIGSERIAL PRIMARY KEY,
    task_id           BIGINT NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    ecosystem         VARCHAR(32)  NOT NULL,
    name              VARCHAR(255) NOT NULL,
    version           VARCHAR(128) NOT NULL,
    purl              VARCHAR(512) NOT NULL,
    license           VARCHAR(128) DEFAULT 'UNKNOWN',
    is_direct         BOOLEAN NOT NULL DEFAULT TRUE,
    manifest_path     VARCHAR(512) NOT NULL,
    parent_purl       VARCHAR(512) DEFAULT '',
    dependency_depth  SMALLINT NOT NULL DEFAULT 1,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_task_components_task ON task_components(task_id);
CREATE INDEX IF NOT EXISTS idx_task_components_purl ON task_components(purl);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id              BIGSERIAL PRIMARY KEY,
    vuln_id         VARCHAR(64)  NOT NULL UNIQUE,
    aliases         JSONB NOT NULL DEFAULT '[]',
    source          VARCHAR(32)  NOT NULL,
    title           VARCHAR(512) NOT NULL,
    description     TEXT DEFAULT '',
    severity        VARCHAR(16)  NOT NULL,
    cvss_score      NUMERIC(4,1),
    cvss_vector     VARCHAR(128) DEFAULT '',
    cwe_ids         JSONB NOT NULL DEFAULT '[]',
    references_json JSONB NOT NULL DEFAULT '[]',
    published_at    TIMESTAMPTZ,
    modified_at     TIMESTAMPTZ,
    raw_payload     JSONB,
    cached_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_vulns_severity ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_vulns_aliases_gin ON vulnerabilities USING GIN (aliases);

CREATE TABLE IF NOT EXISTS task_vulnerabilities (
    id                BIGSERIAL PRIMARY KEY,
    task_id           BIGINT NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    component_id      BIGINT NOT NULL REFERENCES task_components(id) ON DELETE CASCADE,
    vulnerability_id  BIGINT NOT NULL REFERENCES vulnerabilities(id),
    matched_provider  VARCHAR(32)  NOT NULL,
    affected_range    VARCHAR(255) DEFAULT '',
    fixed_version     VARCHAR(128) DEFAULT '',
    severity          VARCHAR(16)  NOT NULL,
    triage_status     VARCHAR(32)  NOT NULL DEFAULT 'OPEN',
    triage_comment    TEXT DEFAULT '',
    triaged_by        BIGINT REFERENCES users(id),
    triaged_at        TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (task_id, component_id, vulnerability_id)
);
CREATE INDEX IF NOT EXISTS idx_task_vulns_task_sev ON task_vulnerabilities(task_id, severity, triage_status);

CREATE TABLE IF NOT EXISTS ai_analyses (
    id                    BIGSERIAL PRIMARY KEY,
    task_id               BIGINT NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    task_vulnerability_id BIGINT REFERENCES task_vulnerabilities(id) ON DELETE CASCADE,
    analysis_type         VARCHAR(32) NOT NULL,
    model_name            VARCHAR(128) NOT NULL,
    risk_verdict          VARCHAR(32) DEFAULT '',
    confidence            NUMERIC(3,2) CHECK (confidence BETWEEN 0 AND 1),
    summary               TEXT NOT NULL,
    remediation_plan      TEXT DEFAULT '',
    evidence_json         JSONB NOT NULL DEFAULT '[]',
    prompt_tokens         INT NOT NULL DEFAULT 0,
    completion_tokens     INT NOT NULL DEFAULT 0,
    created_by            BIGINT REFERENCES users(id),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ai_analyses_task ON ai_analyses(task_id, task_vulnerability_id);

CREATE TABLE IF NOT EXISTS system_integrations (
    id               BIGSERIAL PRIMARY KEY,
    provider_key     VARCHAR(64) NOT NULL UNIQUE,
    enabled          BOOLEAN NOT NULL DEFAULT FALSE,
    config_json      JSONB NOT NULL DEFAULT '{}',
    secret_encrypted TEXT DEFAULT '',
    updated_by       BIGINT REFERENCES users(id),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT REFERENCES users(id),
    username    VARCHAR(64) DEFAULT '',
    action      VARCHAR(64) NOT NULL,
    resource    VARCHAR(64) NOT NULL,
    resource_id VARCHAR(64) DEFAULT '',
    ip_address  VARCHAR(64) DEFAULT '',
    detail_json JSONB DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);

