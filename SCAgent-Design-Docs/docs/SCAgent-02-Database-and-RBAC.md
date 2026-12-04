# SCAgent 数据库 Schema 与用户/部门/RBAC 权限设计文档

**文档编号**: `SCAGENT-DOC-02`  
**数据库引擎**: PostgreSQL 16+  
**文档用途**: 定义核心表结构（完整 DDL）、部门树数据隔离模型、RBAC 权限矩阵与默认种子数据规范

---

## 1. 权限与组织架构模型（IAM + Data Scope）

SCAgent 采用经典的 **用户（User）— 部门（Department）— 角色（Role）— 权限（Permission）** 四层模型，并结合 **部门数据权限（Data Scope）** 解决企业多团队隔离需求。

### 1.1 部门树设计（Materialized Path 物化路径）

使用 `parent_id` + `ancestors`（如 `0,1,3`）存储树形部门结构：
- **查询子部门极快**：查询部门 `3` 及其所有下级部门，只需 `WHERE ancestors LIKE '0,1,3,%' OR id = 3`，无需递归 CTE，配合前缀索引毫秒级返回。
- **成员归属**：每个用户归属于一个主部门（`users.dept_id`）。

### 1.2 数据权限范围（`roles.data_scope`）

当用户查询扫描任务、Git 仓库配置、漏洞列表时，后端 Repository 层自动注入数据权限条件（若用户拥有多个角色，取**权限最大集**）：

| `data_scope` 枚举值 | 含义 | SQL 过滤逻辑 |
| :--- | :--- | :--- |
| `ALL` | 全部数据（超级管理员 / 安全总监） | 不加部门/创建人过滤 |
| `DEPT_AND_CHILD` | 本部门及所有子部门数据（部门主管 / 安全BP） | `dept_id IN (当前用户部门及所有下级部门ID)` |
| `DEPT_ONLY` | 仅本部门数据（普通研发/测试成员） | `dept_id = 当前用户 dept_id` |
| `SELF_ONLY` | 仅本人创建的数据（外包/访客） | `created_by = 当前用户 id` |

### 1.3 预设角色与功能权限码（RBAC）

权限码采用 `模块:动作` 命名规范，后端中间件与前端按钮级权限共用同一套权限码：

| 权限模块 | 权限码 (`code`) | 权限说明 |
| :--- | :--- | :--- |
| **扫描任务** | `task:read` / `task:create` / `task:execute` / `task:delete` | 查看、创建、启动/重试、删除扫描任务 |
| **漏洞与组件** | `vuln:read` / `vuln:triage` / `sbom:export` | 查看漏洞/组件、标记漏洞处置状态（误报/已修复/忽略）、导出 SBOM |
| **AI 分析** | `ai:analyze` | 触发 AI Agent 漏洞研判与修复建议生成 |
| **Git 配置** | `git_config:read` / `git_config:write` | 管理 Git 仓库认证凭证（Token / SSH Key） |
| **系统配置** | `integration:manage` | 配置外部漏洞源（OSV/GHSA/Snyk）与 LLM 模型参数 |
| **组织与权限** | `user:manage` / `dept:manage` / `role:manage` | 管理用户、部门树与角色权限分配 |
| **审计日志** | `audit:read` | 查看系统操作审计记录 |

**系统初始化内置 4 个默认角色**：
1. `super_admin`（超级管理员）：`data_scope = ALL`，拥有全部权限（不可删除）。
2. `sec_admin`（安全管理员）：`data_scope = DEPT_AND_CHILD`，拥有除 `role:manage` 外的全部业务与安全治理权限。
3. `developer`（研发工程师）：`data_scope = DEPT_ONLY`，拥有 `task:*`、`vuln:read`、`vuln:triage`、`sbom:export`、`ai:analyze`、`git_config:*`。
4. `auditor`（只读审计员）：`data_scope = ALL`，拥有 `task:read`、`vuln:read`、`sbom:export`、`audit:read`。

---

## 2. 核心实体关系图（ER Diagram）

```mermaid
erDiagram
    departments ||--o{ departments : "parent_id"
    departments ||--o{ users : "belongs_to"
    users ||--o{ user_roles : "has"
    roles ||--o{ user_roles : "assigned_to"
    roles ||--o{ role_permissions : "grants"
    permissions ||--o{ role_permissions : "mapped_to"

    departments ||--o{ git_configs : "owns"
    departments ||--o{ scan_tasks : "owns"
    users ||--o{ scan_tasks : "creates"
    git_configs ||--o{ scan_tasks : "used_by"

    scan_tasks ||--o{ task_components : "detects"
    scan_tasks ||--o{ task_vulnerabilities : "finds"
    task_components ||--o{ task_vulnerabilities : "affected_by"
    vulnerabilities ||--o{ task_vulnerabilities : "references"
    task_vulnerabilities ||--o{ ai_analyses : "analyzed_by"
```

---

## 3. PostgreSQL 完整建表 DDL

> **实现规范**：所有主键采用 `BIGSERIAL`（或 `UUID`，本文档统一采用 `BIGSERIAL` 以提升索引效率与可读性），时间字段统一使用 `TIMESTAMPTZ`（UTC 存储），软删除使用 `deleted_at`。

### 3.1 IAM 模块（部门、用户、角色、权限）

```sql
-- 1. 部门表
CREATE TABLE departments (
    id          BIGSERIAL PRIMARY KEY,
    parent_id   BIGINT NOT NULL DEFAULT 0,          -- 0 表示顶级部门
    ancestors   VARCHAR(512) NOT NULL DEFAULT '0',  -- 物化路径，如 '0,1,3'
    name        VARCHAR(128) NOT NULL,
    code        VARCHAR(64)  NOT NULL UNIQUE,       -- 部门编码，如 'ENG-SEC'
    sort_order  INT NOT NULL DEFAULT 0,
    status      SMALLINT NOT NULL DEFAULT 1,        -- 1=启用, 0=禁用
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at  TIMESTAMPTZ
);
CREATE INDEX idx_departments_parent ON departments(parent_id) WHERE deleted_at IS NULL;
CREATE INDEX idx_departments_ancestors ON departments(ancestors text_pattern_ops) WHERE deleted_at IS NULL;

-- 2. 用户表
CREATE TABLE users (
    id            BIGSERIAL PRIMARY KEY,
    dept_id       BIGINT NOT NULL REFERENCES departments(id),
    username      VARCHAR(64)  NOT NULL UNIQUE,
    email         VARCHAR(128) NOT NULL UNIQUE,
    display_name  VARCHAR(128) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,            -- bcrypt hash
    status        SMALLINT NOT NULL DEFAULT 1,      -- 1=启用, 0=禁用
    last_login_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at    TIMESTAMPTZ
);
CREATE INDEX idx_users_dept_id ON users(dept_id) WHERE deleted_at IS NULL;

-- 3. 角色表
CREATE TABLE roles (
    id          BIGSERIAL PRIMARY KEY,
    code        VARCHAR(64)  NOT NULL UNIQUE,
    name        VARCHAR(128) NOT NULL,
    data_scope  VARCHAR(32)  NOT NULL DEFAULT 'DEPT_ONLY', -- ALL / DEPT_AND_CHILD / DEPT_ONLY / SELF_ONLY
    description VARCHAR(255) DEFAULT '',
    is_system   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at  TIMESTAMPTZ
);

-- 4. 权限表
CREATE TABLE permissions (
    id          BIGSERIAL PRIMARY KEY,
    code        VARCHAR(64)  NOT NULL UNIQUE,       -- 如 'task:create'
    name        VARCHAR(128) NOT NULL,
    module      VARCHAR(64)  NOT NULL,              -- 如 'task', 'vuln', 'iam'
    description VARCHAR(255) DEFAULT ''
);

-- 5. 用户-角色关联表 & 角色-权限关联表
CREATE TABLE user_roles (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id BIGINT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE role_permissions (
    role_id       BIGINT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id BIGINT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);
```

### 3.2 Git 凭证配置与扫描任务模块

```sql
-- 6. Git 仓库认证配置表（按部门隔离，敏感字段 AES-256-GCM 加密）
CREATE TABLE git_configs (
    id                BIGSERIAL PRIMARY KEY,
    dept_id           BIGINT NOT NULL REFERENCES departments(id),
    created_by        BIGINT NOT NULL REFERENCES users(id),
    name              VARCHAR(128) NOT NULL,        -- 配置名称，如 '公司内网 GitLab Token'
    auth_type         VARCHAR(32)  NOT NULL,        -- NONE / HTTP_TOKEN / HTTP_BASIC / SSH_KEY
    username          VARCHAR(128) DEFAULT '',      -- HTTP_BASIC 用户名或 oauth2
    secret_encrypted  TEXT DEFAULT '',              -- 加密后的 PAT / 密码 / SSH 私钥
    passphrase_enc    TEXT DEFAULT '',              -- 加密后的 SSH 私钥口令（可选）
    skip_tls_verify   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at        TIMESTAMPTZ
);
CREATE INDEX idx_git_configs_dept ON git_configs(dept_id) WHERE deleted_at IS NULL;

-- 7. 扫描任务表
CREATE TABLE scan_tasks (
    id                BIGSERIAL PRIMARY KEY,
    task_no           VARCHAR(64)  NOT NULL UNIQUE, -- 可读编号，如 'SCA-20261202-0001'
    name              VARCHAR(255) NOT NULL,
    dept_id           BIGINT NOT NULL REFERENCES departments(id),
    created_by        BIGINT NOT NULL REFERENCES users(id),
    source_type       VARCHAR(32)  NOT NULL,        -- UPLOAD / GIT
    -- 上传包字段
    upload_file_name  VARCHAR(255) DEFAULT '',
    upload_file_path  VARCHAR(512) DEFAULT '',
    upload_file_sha256 VARCHAR(64) DEFAULT '',
    -- Git 字段
    git_url           VARCHAR(512) DEFAULT '',
    git_branch        VARCHAR(128) DEFAULT 'main',
    git_commit_sha    VARCHAR(64)  DEFAULT '',      -- 扫描实际检出的 Commit
    git_config_id     BIGINT REFERENCES git_configs(id),
    -- 扫描配置
    ecosystems        JSONB NOT NULL DEFAULT '["java","python","php","go","npm"]',
    vuln_providers    JSONB NOT NULL DEFAULT '["osv"]', -- 可选 ["osv","ghsa","snyk"]
    enable_ai_triage  BOOLEAN NOT NULL DEFAULT FALSE,
    -- 执行状态机
    status            VARCHAR(32)  NOT NULL DEFAULT 'PENDING',
                      -- PENDING -> QUEUED -> CLONING/EXTRACTING -> PARSING -> MATCHING -> AI_ANALYZING -> COMPLETED / FAILED / CANCELLED
    progress          SMALLINT NOT NULL DEFAULT 0,  -- 0..100
    error_message     TEXT DEFAULT '',
    -- 汇总统计（冗余字段用于列表页高速渲染）
    component_count   INT NOT NULL DEFAULT 0,
    vuln_total        INT NOT NULL DEFAULT 0,
    vuln_critical     INT NOT NULL DEFAULT 0,
    vuln_high         INT NOT NULL DEFAULT 0,
    vuln_medium       INT NOT NULL DEFAULT 0,
    vuln_low          INT NOT NULL DEFAULT 0,
    sbom_cyclonedx    JSONB,                        -- 完整 CycloneDX 1.7 SBOM JSON
    started_at        TIMESTAMPTZ,
    finished_at       TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at        TIMESTAMPTZ
);
CREATE INDEX idx_scan_tasks_dept_status ON scan_tasks(dept_id, status, created_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX idx_scan_tasks_creator ON scan_tasks(created_by, created_at DESC) WHERE deleted_at IS NULL;

-- 8. 扫描任务执行日志表（用于前端实时日志与排错）
CREATE TABLE scan_task_logs (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    level      VARCHAR(16) NOT NULL DEFAULT 'INFO', -- INFO / WARN / ERROR
    stage      VARCHAR(32) NOT NULL,                -- INGEST / PARSE / MATCH / AI
    message    TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_task_logs_task_id ON scan_task_logs(task_id, id ASC);
```

### 3.3 组件、漏洞库与 AI 研判模块

```sql
-- 9. 任务检出的开源组件表
CREATE TABLE task_components (
    id                BIGSERIAL PRIMARY KEY,
    task_id           BIGINT NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    ecosystem         VARCHAR(32)  NOT NULL,        -- maven / pypi / composer / golang / npm
    name              VARCHAR(255) NOT NULL,        -- 如 'org.apache.logging.log4j:log4j-core'
    version           VARCHAR(128) NOT NULL,
    purl              VARCHAR(512) NOT NULL,        -- 标准 PURL，如 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1'
    license           VARCHAR(128) DEFAULT 'UNKNOWN',
    is_direct         BOOLEAN NOT NULL DEFAULT TRUE,-- 是否直接依赖
    manifest_path     VARCHAR(512) NOT NULL,        -- 来源清单文件路径，如 'services/order/pom.xml'
    parent_purl       VARCHAR(512) DEFAULT '',      -- 直接父依赖 PURL（用于前端渲染依赖树）
    dependency_depth  SMALLINT NOT NULL DEFAULT 1,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_task_components_task ON task_components(task_id);
CREATE INDEX idx_task_components_purl ON task_components(purl);

-- 10. 全局漏洞元数据缓存表（去重存储来自 OSV / GHSA / Snyk 的漏洞详情）
CREATE TABLE vulnerabilities (
    id                BIGSERIAL PRIMARY KEY,
    vuln_id           VARCHAR(64)  NOT NULL UNIQUE, -- 主编号：优先 CVE-xxxx，否则 GHSA-xxxx / SNYK-xxxx
    aliases           JSONB NOT NULL DEFAULT '[]',  -- 关联编号数组，如 ["GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"]
    source            VARCHAR(32)  NOT NULL,        -- osv / ghsa / snyk
    title             VARCHAR(512) NOT NULL,
    description       TEXT DEFAULT '',
    severity          VARCHAR(16)  NOT NULL,        -- CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN
    cvss_score        NUMERIC(4,1),                 -- 0.0 - 10.0
    cvss_vector       VARCHAR(128) DEFAULT '',
    cwe_ids           JSONB NOT NULL DEFAULT '[]',  -- ["CWE-502"]
    references_json   JSONB NOT NULL DEFAULT '[]',  -- [{"type":"ADVISORY","url":"https://..."}]
    published_at      TIMESTAMPTZ,
    modified_at       TIMESTAMPTZ,
    raw_payload       JSONB,                        -- 原始 API 响应快照
    cached_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_vulns_severity ON vulnerabilities(severity);
CREATE INDEX idx_vulns_aliases_gin ON vulnerabilities USING GIN (aliases);

-- 11. 任务-组件-漏洞命中结果表（含处置状态与修复版本）
CREATE TABLE task_vulnerabilities (
    id                BIGSERIAL PRIMARY KEY,
    task_id           BIGINT NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    component_id      BIGINT NOT NULL REFERENCES task_components(id) ON DELETE CASCADE,
    vulnerability_id  BIGINT NOT NULL REFERENCES vulnerabilities(id),
    matched_provider  VARCHAR(32)  NOT NULL,        -- osv / ghsa / snyk
    affected_range    VARCHAR(255) DEFAULT '',      -- 如 '>=2.0-beta9, <2.15.0'
    fixed_version     VARCHAR(128) DEFAULT '',      -- 推荐最小安全修复版本
    severity          VARCHAR(16)  NOT NULL,        -- 冗余严重等级，加速筛选
    triage_status     VARCHAR(32)  NOT NULL DEFAULT 'OPEN',
                      -- OPEN / CONFIRMED / FALSE_POSITIVE / ACCEPTED_RISK / FIXED
    triage_comment    TEXT DEFAULT '',
    triaged_by        BIGINT REFERENCES users(id),
    triaged_at        TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (task_id, component_id, vulnerability_id)
);
CREATE INDEX idx_task_vulns_task_sev ON task_vulnerabilities(task_id, severity, triage_status);

-- 12. AI Agent 研判记录表
CREATE TABLE ai_analyses (
    id                     BIGSERIAL PRIMARY KEY,
    task_id                BIGINT NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    task_vulnerability_id  BIGINT REFERENCES task_vulnerabilities(id) ON DELETE CASCADE, -- NULL 表示整任务汇总报告
    analysis_type          VARCHAR(32) NOT NULL,    -- VULN_TRIAGE / TASK_SUMMARY / UPGRADE_PLAN
    model_name             VARCHAR(128) NOT NULL,
    risk_verdict           VARCHAR(32) DEFAULT '',  -- REACHABLE / LIKELY_REACHABLE / UNLIKELY / NEEDS_MANUAL
    confidence             NUMERIC(3,2),            -- 0.00 - 1.00
    summary                TEXT NOT NULL,           -- 风险解读摘要（Markdown）
    remediation_plan       TEXT DEFAULT '',         -- 升级/缓解方案与兼容性提示
    evidence_json          JSONB NOT NULL DEFAULT '[]', -- Agent 工具调用证据（命中的代码文件/行号/调用函数）
    prompt_tokens          INT NOT NULL DEFAULT 0,
    completion_tokens      INT NOT NULL DEFAULT 0,
    created_by             BIGINT REFERENCES users(id),
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_ai_analyses_task ON ai_analyses(task_id, task_vulnerability_id);
```

### 3.4 系统集成配置与审计日志表

```sql
-- 13. 外部集成与 AI 模型配置表（单行或按 key 存储）
CREATE TABLE system_integrations (
    id               BIGSERIAL PRIMARY KEY,
    provider_key     VARCHAR(64) NOT NULL UNIQUE,   -- 'osv' / 'ghsa' / 'snyk' / 'llm'
    enabled          BOOLEAN NOT NULL DEFAULT FALSE,
    config_json      JSONB NOT NULL DEFAULT '{}',   -- 非敏感配置（base_url, org_id, model_name, timeout_sec）
    secret_encrypted TEXT DEFAULT '',               -- 加密后的 API Token / Key
    updated_by       BIGINT REFERENCES users(id),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 14. 审计日志表
CREATE TABLE audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT REFERENCES users(id),
    username    VARCHAR(64) DEFAULT '',
    action      VARCHAR(64) NOT NULL,               -- 如 'TASK_CREATE', 'VULN_TRIAGE', 'ROLE_UPDATE'
    resource    VARCHAR(64) NOT NULL,
    resource_id VARCHAR(64) DEFAULT '',
    ip_address  VARCHAR(64) DEFAULT '',
    detail_json JSONB DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_audit_logs_created ON audit_logs(created_at DESC);
```

---

## 4. 初始化种子数据要求（Seed Data）

系统首次启动执行 Migration 后，需幂等写入以下初始化数据：
1. **默认根部门**：`id=1, parent_id=0, ancestors='0', name='总公司', code='ROOT'`。
2. **默认管理员账号**：`username='admin'`，初始密码从环境变量 `SCAGENT_INIT_ADMIN_PASSWORD` 读取（未设置时启动日志打印一次性随机密码并提示修改），绑定 `super_admin` 角色。
3. **默认集成配置**：
   - `osv`: `enabled=true`, `base_url="https://api.osv.dev"`
   - `ghsa`: `enabled=true`（支持匿名低频查询或配置 GitHub Token 提额）, `base_url="https://api.github.com"`
   - `snyk`: `enabled=false`（待管理员填入 `org_id` 与 Snyk API Token 后启用）, `base_url="https://api.snyk.io"`
   - `llm`: `enabled=false`（待管理员填入 OpenAI 兼容 `base_url`、`model` 与 `api_key` 后启用）
