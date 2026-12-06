# SCAgent 准商业化能力升级详细设计文档

**文档编号**: `SCAGENT-DOC-09`
**适用范围**: 在现有 `MichaelWalkerx/SCAgent`（Go 1.23 + PostgreSQL 16 + React 18）基础上的商业化核心能力升级
**范围边界**: 本文档聚焦产品核心能力（全局 0-day 反查、许可证合规与报告导出、AI 研判缓存/记忆与一键提 PR、JAR/WAR 制品与投毒检测、协同 SLA 与 Webhook/PAT）；**不包含**部署运维改造与版本增量 Diff

---

## 1. 升级能力总览架构

```mermaid
flowchart TB
    subgraph NewUI["前端新增与增强模块 (React 18 + TS)"]
        U1["全局 0-day 组件反查页\n(/assets/search)"]
        U2["任务详情增强\nPDF/Excel 报告导出 + 一键提 PR + 整改人/SLA"]
        U3["许可证合规策略与 AI 成本看板\n(/settings/policies)"]
        U4["个人 API Token 与 Webhook 管理\n(/settings/webhooks)"]
    end

    subgraph NewBackend["Go 后端新增核心模块"]
        B1["AssetSearchService\n跨任务全局组件反查 (严格遵循 DataScope)"]
        B2["LicenseEngine & ReportGenerator\nSPDX 表达式分级 + Excel/PDF 归档报告"]
        B3["AI Enhancement\n研判结果缓存 + 团队误报记忆 + Git 自动提 PR"]
        B4["ArchiveScanner & MalwareDetector\nJAR/WAR 纯 Go 解析 + GHSA Malware 投毒告警"]
        B5["Collab & OpenAPI\nSLA 指派 + 飞书/企微/钉钉 Webhook + PAT 鉴权"]
    end

    NewUI --> NewBackend
```

---

## 2. 数据库增量迁移设计（`migrations/003_commercial_features.sql`）

以下 DDL 与现有 `001_init.sql`、`002_maven_component_meta.sql` 保持完全向后兼容：

```sql
-- 1. 扩展 task_components：许可证风险分级与投毒标记
ALTER TABLE task_components
    ADD COLUMN IF NOT EXISTS license_risk       VARCHAR(32) NOT NULL DEFAULT 'UNKNOWN', -- PERMISSIVE / WEAK_COPYLEFT / STRONG_COPYLEFT / UNKNOWN
    ADD COLUMN IF NOT EXISTS has_install_script BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_task_components_name_ver ON task_components(ecosystem, name, version);
CREATE INDEX IF NOT EXISTS idx_task_components_lic_risk ON task_components(task_id, license_risk);

-- 2. 扩展 task_vulnerabilities：投毒标记、整改指派人、SLA 截止时间、自动修复 PR 链接
ALTER TABLE task_vulnerabilities
    ADD COLUMN IF NOT EXISTS is_malware  BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS assignee_id BIGINT REFERENCES users(id),
    ADD COLUMN IF NOT EXISTS due_date    TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS fix_pr_url  VARCHAR(512) DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_task_vulns_assignee ON task_vulnerabilities(assignee_id, triage_status);

-- 3. AI 研判结果缓存表（相同漏洞 + 同组件 + 同代码指纹直接命中，零 Token 消耗）
CREATE TABLE IF NOT EXISTS ai_analysis_cache (
    id                BIGSERIAL PRIMARY KEY,
    cache_key         VARCHAR(64) NOT NULL UNIQUE, -- SHA256(vuln_id | purl | code_fingerprint)
    model_name        VARCHAR(128) NOT NULL,
    risk_verdict      VARCHAR(32) NOT NULL,
    confidence        NUMERIC(3,2) NOT NULL,
    summary           TEXT NOT NULL,
    remediation_plan  TEXT DEFAULT '',
    evidence_json     JSONB NOT NULL DEFAULT '[]',
    hit_count         INT NOT NULL DEFAULT 1,
    expires_at        TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. 团队误报与研判记忆库（AI 研判前自动检索匹配规则作为参考上下文）
CREATE TABLE IF NOT EXISTS triage_knowledge (
    id                BIGSERIAL PRIMARY KEY,
    dept_id           BIGINT NOT NULL REFERENCES departments(id),
    vuln_id           VARCHAR(64) DEFAULT '',      -- 可选，按 CVE/GHSA 精确匹配
    package_name      VARCHAR(255) NOT NULL,       -- 如 'lodash' 或 'log4j-core'
    verdict_hint      VARCHAR(32) NOT NULL,        -- FALSE_POSITIVE / ACCEPTED_RISK / CONFIRMED
    rationale         TEXT NOT NULL,               -- 团队研判依据，如 '全公司仅使用 debounce，禁用 template'
    created_by        BIGINT REFERENCES users(id),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at        TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_triage_knowledge_pkg ON triage_knowledge(package_name, vuln_id) WHERE deleted_at IS NULL;

-- 5. Webhook 告警通知配置表（支持飞书 / 企微 / 钉钉 / 通用 JSON）
CREATE TABLE IF NOT EXISTS webhook_configs (
    id               BIGSERIAL PRIMARY KEY,
    dept_id          BIGINT NOT NULL REFERENCES departments(id),
    name             VARCHAR(128) NOT NULL,
    channel_type     VARCHAR(32) NOT NULL,         -- FEISHU / WECOM / DINGTALK / GENERIC
    url_encrypted    TEXT NOT NULL,                -- AES-256-GCM 加密存储
    secret_encrypted TEXT DEFAULT '',              -- 加签密钥（可选）
    trigger_events   JSONB NOT NULL DEFAULT '["SCAN_COMPLETED","CRITICAL_REACHABLE"]',
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    created_by       BIGINT REFERENCES users(id),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. 个人访问令牌表（供 scagent-cli 与外部脚本免登录调用）
CREATE TABLE IF NOT EXISTS api_tokens (
    id           BIGSERIAL PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         VARCHAR(128) NOT NULL,
    token_prefix VARCHAR(16) NOT NULL,             -- 如 'sca_pat_9a2f'（用于列表展示）
    token_hash   VARCHAR(64) NOT NULL UNIQUE,      -- SHA-256(raw_token)
    expires_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at   TIMESTAMPTZ
);
```

---

## 3. 模块一：全局组件 0-day 应急反查（`internal/service/asset_search.go`）

解决突发高危 0-day（如 Log4j2、Fastjson、OpenSSL）时，安全团队需要在数秒内定位“全公司哪些部门、哪些项目用到了受影响版本”的核心痛点。

### 3.1 API 接口规范

| Method | Endpoint | 权限码 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/assets/components/search` | `vuln:read` | 全局反查组件（自动应用 `ApplyDataScope` 部门数据权限） |
| `GET` | `/api/v1/assets/components/export` | `vuln:read` | 将当前反查命中的全部受影响任务与组件导出为 Excel (`.xlsx`) |

**查询参数**：
- `keyword`: 组件名模糊匹配（如 `log4j`、`fastjson`、`lodash`）或完整 PURL
- `ecosystem`: 可选过滤（`maven` / `npm` / `pypi` / `golang` / `composer`）
- `version_prefix` 或 `version_range`: 可选版本过滤（如 `2.14` 或 `<2.17.1`，后端基于 SemVer 比较）
- `dept_id`: 可选部门筛选（必须在用户 DataScope 允许范围内）
- `latest_only`: 默认 `true`（仅检索每个项目/任务名下最新一次已完成的扫描记录，避免历史重复扫描干扰统计）

### 3.2 返回结构与前端交互（`/assets/search`）
- **顶部统计条**：命中受影响任务数、涉及部门数、命中的不同版本分布（例如 `2.14.1 (5个)`、`2.17.0 (2个)`）。
- **快捷 0-day 预设标签**：支持一键点击常用高危组件（`log4j-core`、`fastjson`、`spring-webmvc`、`lodash`）快速演练反查。
- **结果表格**：展示任务名称、所属部门、负责人、命中的组件与精确版本、依赖层级（直接/传递）、清单文件路径、关联漏洞数，以及一键跳转至任务详情页。

---

## 4. 模块二：许可证合规分级与商业级报告导出

### 4.1 开源许可证合规分级引擎（`internal/scanner/license/classifier.go`）

内置标准 SPDX 许可证风险映射表，并支持解析复合表达式（遇到 `A OR B` 取**最低风险**；遇到 `A AND B` 取**最高风险**）：

| 风险等级 (`license_risk`) | 典型 SPDX 标识 | 商业合规含义 | 前端色标 |
| :--- | :--- | :--- | :--- |
| `STRONG_COPYLEFT` | `GPL-2.0`, `GPL-3.0`, `AGPL-3.0`, `SSPL-1.0` | 强传染性协议，闭源商业分发存在法务合规高风险 | 红色 `#f04438` |
| `WEAK_COPYLEFT` | `LGPL-2.1`, `LGPL-3.0`, `MPL-2.0`, `EPL-2.0` | 弱传染性协议，动态链接通常安全，修改源码需开源 | 橙色 `#f79009` |
| `PERMISSIVE` | `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC` | 商用友好协议，保留版权声明即可安全使用 | 绿色 `#12b76a` |
| `UNKNOWN` | `UNKNOWN`, `NOASSERTION`, 空值或自定义协议 | 未识别协议，需人工核查组件仓库 LICENSE 文件 | 灰色 `#667085` |

### 4.2 商业级报告导出接口（`internal/service/report_export.go`）

| Method | Endpoint | 权限码 | 导出格式与内容结构 |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/tasks/:id/reports/excel` | `sbom:export` | 使用纯 Go `github.com/xuri/excelize/v2` 生成 3 个工作表：<br>1) **执行总览**（任务信息、风险分布、许可证合规汇总）<br>2) **漏洞整改台账**（CVE、等级、CVSS、组件/版本、修复版本、AI 可达性结论、整改人、SLA、处置状态）<br>3) **开源组件与许可证清单**（生态、PURL、解析来源、直接/传递、许可证与风险分级） |
| `GET` | `/api/v1/tasks/:id/reports/pdf` | `sbom:export` | 使用纯 Go PDF 生成库（如 `github.com/go-pdf/fpdf` 或 `maroto` + 内置中文字体）或服务端 HTML 模板输出正式归档报告，包含：封面页、风险评分与统计表、AI 执行摘要、P0/P1 高危漏洞详情与修复建议、强传染性许可证预警清单 |

---

## 5. 模块三：AI 差异化闭环升级（缓存 + 记忆 + 一键提 PR）

### 5.1 AI 研判结果缓存（`internal/agent/cache.go`）
1. 在执行 LLM 推理前，先通过只读工具提取受影响代码片段，计算稳定指纹：
   ```text
   cache_key = SHA256(vuln_id + "|" + component_purl + "|" + normalized_code_snippets)
   ```
2. 查询 `ai_analysis_cache`（未过期且 `model_name` 一致）：
   - **命中**：直接复用结论写入 `ai_analyses`（`prompt_tokens = 0, completion_tokens = 0`），并 `hit_count += 1`，前端标注“缓存命中（0 Token）”。
   - **未命中**：正常执行 ReAct 研判，成功后写入缓存表（默认 TTL 7 天）。

### 5.2 团队误报知识库（`triage_knowledge`）
- 当用户在漏洞详情抽屉将某漏洞标记为 `FALSE_POSITIVE` 或 `ACCEPTED_RISK` 时，勾选 **“沉淀为团队 AI 研判经验”**，自动写入 `triage_knowledge`。
- 后续 AI Agent 在研判同类组件/漏洞时，自动查询该部门（及根部门）的历史 `triage_knowledge`（最多注入 3 条）作为 System Prompt 中的 `<team_triage_memory>` 参考，显著降低同类项目的重复人工复核。

### 5.3 AI 一键生成修复 PR / MR（`internal/service/auto_pr.go`）

| Method | Endpoint | 权限码 | 说明 |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/vulnerabilities/:task_vuln_id/create-pr` | `vuln:triage` | 自动在目标仓库创建安全升级分支并发起 PR/MR |

**执行流水线（严格安全受控）**：
1. **前置校验**：任务必须为 `GIT` 来源、绑定有效 `git_config_id` 且存在明确的 `fixed_version`；当前仅自动修改 `pom.xml` 或 `package.json` 中的精确版本行（不修改业务代码）。
2. **分支与补丁提交**：
   - 浅克隆目标分支至临时目录，检出新分支 `scagent/fix-<vuln_id>-<short_ts>`。
   - 依据精确 XML/JSON 路径替换目标组件版本号（替换前后做语法校验，防止破坏格式）。
   - 执行 `git commit -m "fix(security): upgrade <pkg> to <fixed_version> for <vuln_id>"` 并 `git push origin <branch>`。
3. **自动调用平台 API 创建 PR/MR**：
   - **GitHub**：`POST /repos/{owner}/{repo}/pulls`
   - **GitLab**：`POST /api/v4/projects/{id}/merge_requests`
   - **Gitee**：`POST /api/v5/repos/{owner}/{repo}/pulls`
   - PR 描述自动附上 CVE 编号、CVSS 评分、AI 可达性结论与回滚说明；成功后将返回的 `html_url` 写入 `task_vulnerabilities.fix_pr_url` 并在前端展示“查看修复 PR”按钮。

### 5.4 AI Token 消耗统计接口
- `GET /api/v1/ai/usage?days=30`（需 `integration:manage` 或 `task:read`）：按部门与日期聚合 `ai_analyses` 的 `prompt_tokens`、`completion_tokens`、缓存命中率，供管理员在集成设置页直观监控成本。

---

## 6. 模块四：JAR/WAR 二进制制品扫描与供应链投毒检测

### 6.1 JAR / WAR / EAR 纯 Go 制品扫描器（`internal/scanner/parser/java_archive.go`）
解决外包或第三方供应商只交付编译包（`.jar`/`.war`）而无 `pom.xml` 的场景，纯 Go `archive/zip` 零 JDK 依赖实现：
1. **嵌套解包**：检测到上传压缩包本身为 `.jar`/`.war` 或内部包含 `WEB-INF/lib/*.jar`、`BOOT-INF/lib/*.jar` 时自动触发（防 Zip Bomb，最大递归深度 3 层）。
2. **精确坐标提取（优先级从高到低）**：
   - **P1**：读取 JAR 内 `META-INF/maven/<groupId>/<artifactId>/pom.properties`，直接获得 100% 准确的 `groupId`、`artifactId`、`version`（标记 `resolution_source = "JAR_MANIFEST"`）。
   - **P2**：若缺失 `pom.properties`，计算该 `.jar` 文件的 `SHA-1` 哈希，并发调用 [deps.dev API (`Query` by SHA-1)](https://docs.deps.dev/api/v3/)（`GET /v3/query?hash.type=SHA1&hash.value=<base64_sha1>`）反查官方 Maven 坐标。
   - **P3**：仍未命中时从 `META-INF/MANIFEST.MF`（`Implementation-Title` / `Implementation-Version`）或文件名正则（`<artifact>-<version>.jar`）兜底提取，并标注低置信度 `0.60`。

### 6.2 供应链投毒前置告警
1. 在 `internal/scanner/matcher/ghsa.go` 对接 [GitHub Advisory Database API](https://docs.github.com/en/rest/security-advisories/global-advisories) 时，除默认 `type=reviewed` 外，追加并发查询 `type=malware`（针对 `npm`、`pypi`、`maven`、`go`、`composer`）。
2. 凡命中 `type=malware` 的记录，强制设置 `severity = "CRITICAL"`、`is_malware = true`；前端漏洞表格与结果详情页置顶展示醒目的 **“供应链投毒 (Malware)”** 红色标识。
3. npm 锁文件解析出 `has_install_script = true` 的组件在组件清单中附带“含安装钩子脚本”安全提醒标记。

---

## 7. 模块五：研发协同闭环（SLA 指派 + Webhook + PAT）

### 7.1 漏洞整改指派与 SLA
- 扩展 `PATCH /api/v1/vulnerabilities/:task_vuln_id/triage` 请求体，增加可选字段 `assignee_id`（整改人）与 `due_date`（截止时间）。
- 默认 SLA 建议策略（前端表单自动预填，可手动修改）：`CRITICAL` 3 天、`HIGH` 7 天、`MEDIUM` 30 天；列表中对 `due_date < NOW()` 且未 `FIXED`/`FALSE_POSITIVE` 的记录标红显示“已逾期 X 天”。

### 7.2 Webhook 告警通知（`internal/service/notifier.go`）
- 提供 `GET/POST/PUT/DELETE /api/v1/webhooks` 及 `POST /api/v1/webhooks/:id/test`（权限 `integration:manage`）。
- 扫描完成或 AI 研判命中 `CRITICAL + REACHABLE` 时，异步组装结构化卡片消息推送至飞书 / 企微 / 钉钉（包含任务名、严重/高危统计、可达漏洞 Top 3 与直达结果详情页链接），失败最多重试 2 次并记录日志。

### 7.3 个人访问令牌（PAT）鉴权（供 `scagent-cli` 与外部集成）
- 接口：`GET/POST/DELETE /api/v1/auth/tokens`（用户管理自己的 PAT，创建时仅明文返回一次 `sca_pat_<32字节随机十六进制>`，数据库仅存 `SHA-256` 哈希）。
- 中间件兼容：在 `middleware/auth.go` 中，若 `Authorization: Bearer <token>` 以 `sca_pat_` 开头，则按 `token_hash` 查 `api_tokens`（校验未吊销、未过期），加载对应用户的 `Principal`（同样完整受限于其 RBAC 权限与部门 `DataScope`），并异步更新 `last_used_at`。

---

## 8. 面向下游 AI Agent 的分阶段实施与验收清单

建议按以下 4 个阶段依次交给 AI Coding Agent 落地，每阶段独立验收：

| 阶段 | 实现范围 | 必过验收标准 (Definition of Done) |
| :--- | :--- | :--- |
| **Phase A：数据层 + 全局 0-day 反查** | 执行 `003_commercial_features.sql`；实现 `/assets/components/search` 与 `/export`；前端新增 `/assets/search` 页面 | 单元测试验证 `DEPT_ONLY` 账号反查不会泄露其他部门任务；反查 `log4j-core` 正确聚合受影响任务并成功导出 `.xlsx` |
| **Phase B：许可证合规 + PDF/Excel 报告** | 实现 `license/classifier.go`（含 `OR`/`AND` 表达式解析）；实现 Excel 多 Sheet 导出与 PDF 报告导出；前端任务详情页接入导出按钮 | 单测覆盖 `GPL-3.0`（高风险）、`MIT OR GPL-3.0`（按 `OR` 降为低风险）、`MIT AND GPL-3.0`（按 `AND` 升为高风险）；导出的 `.xlsx` 与 `.pdf` 可正常打开且中文无乱码 |
| **Phase C：AI 缓存/记忆 + 一键提 PR** | 实现 `ai_analysis_cache`、`triage_knowledge`、`/ai/usage` 与 `/create-pr`（Mock GitHub/GitLab API 单测） | 二次研判同一漏洞命中缓存且 `prompt_tokens == 0`；Mock PR 创建单测验证正确生成分支名、替换 `pom.xml`/`package.json` 版本并返回 PR URL |
| **Phase D：JAR 扫描 + 投毒检测 + 协同闭环** | 实现 `java_archive.go`（`.jar`/`.war` 解析 + SHA-1 反查）、GHSA `type=malware` 检测、SLA 指派、Webhook 通知与 `sca_pat_` 令牌鉴权 | 上传含 `pom.properties` 的测试 `.jar` 准确识别 GAV；使用 `sca_pat_` 令牌调用 `/api/v1/tasks` 成功受控鉴权；Webhook 测试接口发送成功 |
