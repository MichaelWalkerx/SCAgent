# SCAgent 面向 AI 编程 Agent 的分阶段实施任务书

**文档编号**: `SCAGENT-DOC-06`  
**目标读者**: 下游 AI Coding Agent（如 Claude Code、Cursor、Devin、Codex 等）及项目负责人  
**文档用途**: 提供无歧义的分阶段开发拆解、编码规范、环境配置模板、验收标准与推荐提示词，确保 AI Agent 能高质量一次性落地整个项目

---

## 1. 给 AI Coding Agent 的全局执行准则

下游 AI Agent 在开始编码前，必须先通读同目录下的 `SCAGENT-DOC-01` 至 `SCAGENT-DOC-05` 全部 5 份文档，并严格遵守以下约束：

1. **禁止偏离技术栈**：后端必须为纯 Go 1.23+（Gin + GORM + PostgreSQL），前端必须为 React 18 + TypeScript + Vite + Ant Design 5 + Tailwind CSS + TanStack Query + Zustand。
2. **禁止硬编码密钥**：所有加密密钥、数据库密码、JWT Secret 必须通过环境变量注入，严禁提交到代码中。
3. **强制数据权限隔离**：凡涉及 `scan_tasks`、`git_configs`、`task_components`、`task_vulnerabilities` 的查询与操作接口，必须经过统一的 `ApplyDataScope(db, currentUser)` 过滤，禁止绕过。
4. **先测后交**：每个阶段完成时，后端必须通过 `go test ./...` 与 `go vet ./...`，前端必须通过 `npm run typecheck`（`tsc --noEmit`）与 `npm run build`。

---

## 2. 环境变量配置模板（`deploy/.env.example`）

```env
# === 服务端基础配置 ===
SCAGENT_ENV=development
SCAGENT_HTTP_ADDR=:8080
SCAGENT_WORKER_CONCURRENCY=4
SCAGENT_UPLOAD_DIR=/data/scagent/uploads
SCAGENT_WORK_DIR=/tmp/scagent/tasks
SCAGENT_MAX_UPLOAD_MB=200

# === 数据库配置 (PostgreSQL 16) ===
SCAGENT_DB_DSN=postgres://scagent:scagent_pass@postgres:5432/scagent?sslmode=disable

# === 安全密钥（生产环境务必替换） ===
SCAGENT_JWT_SECRET=change-me-to-32-bytes-random-string
SCAGENT_JWT_ACCESS_TTL=2h
SCAGENT_JWT_REFRESH_TTL=168h
SCAGENT_MASTER_KEY=0123456789abcdef0123456789abcdef  # 32 字节 AES-256-GCM 主密钥

# === 初始化管理员密码 ===
SCAGENT_INIT_ADMIN_PASSWORD=CHANGE_ME_STRONG_ADMIN_PASSWORD

# === 可选：默认外部 API Key（亦可在后台系统设置页动态配置） ===
SCAGENT_GITHUB_TOKEN=
SCAGENT_SNYK_ORG_ID=
SCAGENT_SNYK_TOKEN=
SCAGENT_LLM_BASE_URL=https://api.openai.com/v1
SCAGENT_LLM_MODEL=gpt-4o-mini
SCAGENT_LLM_API_KEY=
```

---

## 3. 分阶段实施路线图（6 个可独立验收的 Milestone）

建议按以下顺序将任务分批交给 AI Coding Agent 执行，每完成一个 Milestone 执行验收后再进入下一阶段：

### Phase 1：工程骨架、数据库迁移与 Docker 环境
- **范围**：
  - 按 `SCAGENT-DOC-01` 第 4 节创建 `backend/`、`frontend/`、`deploy/` 与根 `Makefile`。
  - 编写 `deploy/docker-compose.yml`（包含 `postgres:16-alpine`、`backend`、`frontend` 与 Nginx 反向代理，Nginx 对 `/api/v1/tasks/*/events` 关闭 `proxy_buffering off` 以支持 SSE）。
  - 按 `SCAGENT-DOC-02` 编写完整 SQL Migration（`migrations/001_init.sql`）与幂等 Seed 初始化逻辑（根部门、`admin` 账号、4 个默认角色、全量权限码、4 条 `system_integrations` 默认记录）。
  - 实现 `internal/pkg/crypto`（AES-256-GCM 加解密）、`internal/pkg/response`（统一响应信封）与 `internal/config`。
- **验收标准**：`docker compose up -d postgres` 后运行 `go run ./cmd/server`，数据库 14 张表及种子数据自动创建成功，`GET /healthz` 返回 `200 OK`。

### Phase 2：IAM（用户/部门/RBAC）与 Git 凭证管理
- **范围**：
  - 实现 JWT 签发/刷新中间件、RBAC 权限校验中间件 `RequirePerm("xxx")`、部门物化路径计算与 `ApplyDataScope` GORM Scope。
  - 实现 `SCAGENT-DOC-03` 第 2、3、4 节全部接口（登录、个人信息、部门树 CRUD、用户 CRUD、角色权限管理、Git 配置加密存储与 `git ls-remote` 连接测试）。
- **验收标准**：
  - 编写单元测试验证 4 种 `data_scope`（`ALL`、`DEPT_AND_CHILD`、`DEPT_ONLY`、`SELF_ONLY`）的数据隔离边界。
  - 使用普通 `developer` 账号访问 `user:manage` 接口返回 `40301`；跨部门访问任务或 Git 配置返回 `40302`。

### Phase 3：多语言 SCA 扫描引擎与任务调度器
- **范围**：
  - 实现内存 Worker Pool（支持并发度配置、优雅停机、任务取消 `context.CancelFunc`）与 SSE EventBus。
  - 实现 `source/archive.go`（带 Zip Slip 与 Zip Bomb 防护的 ZIP/TAR.GZ 解压）与 `source/git.go`（安全认证浅克隆）。
  - 按 `SCAGENT-DOC-04` 第 3 节实现 5 大语言解析器：`java`（`pom.xml` + `gradle.lockfile` + `build.gradle`）、`python`（`requirements.txt` + `poetry.lock` + `Pipfile.lock`）、`php`（`composer.lock` + `composer.json`）、`go`（`go.mod`）、`npm`（`package-lock.json` + `pnpm-lock.yaml` + `yarn.lock` + `package.json`）。
  - 实现标准化 PURL 生成与 CycloneDX 1.7 SBOM 导出接口。
- **验收标准**：
  - 为 5 种语言分别准备测试 Fixture 文件（如含变量的 `pom.xml`、含 scoped 包的 `package-lock.json` 等），单元测试断言解析出的组件名、版本、PURL、`IsDirect` 全部准确。
  - 上传含 `../../evil.txt` 路径穿越的恶意 ZIP 测试用例，断言被安全拦截并报错。

### Phase 4：多源漏洞匹配引擎（OSV / GHSA / Snyk）与在线查询
- **范围**：
  - 实现 `VulnProvider` 抽象层、本地 `vulnerabilities` 缓存复用逻辑与跨源别名（CVE/GHSA）去重归并器。
  - 实现 `osv` Provider（对接 `POST /v1/querybatch` + `GET /v1/vulns/{id}`）。
  - 实现 `ghsa` Provider（对接 `GET https://api.github.com/advisories`）。
  - 实现 `snyk` Provider（对接 `GET https://api.snyk.io/rest/orgs/{org_id}/packages/{purl}/issues`，含令牌桶限流与 429 退避）。
  - 实现 `SCAGENT-DOC-03` 第 5、6、7 节的扫描任务、漏洞列表、人工处置（Triage）、在线单包查询与集成配置接口。
- **验收标准**：
  - 使用 Mock HTTP Server 对 3 个 Provider 编写完整单测（覆盖正常匹配、分页、429 限流重试、跨源 CVE/GHSA 别名去重）。
  - 端到端扫描一个包含已知漏洞组件（如 `log4j-core@2.14.1` 或 `lodash@4.17.20`）的测试项目，成功落库并统计各严重等级数量。

### Phase 5：AI Agent 智能研判引擎
- **范围**：
  - 实现轻量 OpenAI 兼容 HTTP 客户端（支持普通 JSON 与 SSE 流式响应）。
  - 实现 `SCAGENT-DOC-04` 第 5 节的 4 个只读工具（`get_vuln_detail`、`get_dependency_path`、`search_code_usage`、`read_manifest_snippet`）与 ReAct Tool-Calling 循环。
  - 实现单漏洞 AI 深度分析（支持 `?stream=true`）与整任务 AI 高管摘要接口，并将结构化 JSON 落库至 `ai_analyses`。
- **验收标准**：
  - 模拟 Tool-Calling 多轮响应单测通过；解析异常或 LLM 超时时有降级错误提示且不影响主扫描任务完成。

### Phase 6：React 前端全套页面与联调交付
- **范围**：
  - 初始化 Vite + React 18 + TS + AntD 5 + Tailwind 项目，封装带自动刷新 Token 的 Axios 实例与 `useTaskSSE` Hook。
  - 按 `SCAGENT-DOC-05` 依次实现：登录页、安全态势总览页、扫描任务列表与双 Tab 创建页（上传包 / Git 配置）、任务详情工作台（实时日志 + 漏洞列表与 AI 研判抽屉 + 组件依赖树 + SBOM 下载）、在线漏洞查询页、Git 凭证管理、系统集成配置页、部门/用户/角色 RBAC 管理页。
- **验收标准**：
  - `npm run typecheck` 与 `npm run build` 零错误通过。
  - 通过 Docker Compose 一键启动前后端与数据库，完成端到端冒烟测试：登录 -> 创建部门与研发用户 -> 配置 Git/上传压缩包 -> 实时观察扫描进度 -> 查看漏洞与组件树 -> 触发 AI 研判 -> 标记处置状态 -> 导出 CycloneDX SBOM。

---

## 4. 推荐给下游 AI Agent 的启动指令模板

你可以将本项目文档放入代码仓库的 `docs/` 目录后，按阶段向 AI Coding Agent 下达如下指令：

> “请仔细阅读 `docs/` 目录下的全部 6 份 SCAgent 设计文档（`SCAgent-01` 至 `SCAgent-06`）。现在开始执行 `SCAgent-06-AI-Agent-Implementation-Guide.md` 中的 **Phase 1** 任务：搭建 Monorepo 目录结构、Docker Compose 编排、PostgreSQL 迁移脚本与基础 Go 服务骨架。完成后运行编译与测试验证，并汇报每个验收项的结果，等待我确认后再进入 Phase 2。”
