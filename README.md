# SCAgent

AI 驱动的软件成分分析（SCA）与开源漏洞治理平台。支持源码压缩包和 Git 仓库扫描、多语言依赖识别、CycloneDX SBOM、多源漏洞匹配、AI 可达性初筛，以及部门级 RBAC 权限治理。

## 核心能力

- **多语言依赖扫描**：Java／Maven、Python、PHP Composer、Go、Node.js、Rust／Cargo、.NET／NuGet、C／C++（Conan／vcpkg／CMake）。
- **Maven 三级解析**：`mvn dependency:tree`、静态 POM＋deps.dev、离线静态兜底；缺失版本可由 AI 辅助补全并标注置信度。
- **漏洞情报**：OSV、GitHub Advisory、Snyk，支持缓存、并发查询、跨源归并和在线 PURL 查询。
- **AI Agent**：通过只读工具检查依赖路径、清单、代码和配置，输出风险结论、证据及修复建议。
- **企业治理**：JWT、部门树、RBAC、数据权限、人工处置、审计日志和 SSE 实时进度。
- **标准化输出**：CycloneDX 1.7 SBOM、组件依赖树和漏洞风险看板。

## 技术栈

- 后端：Go 1.23、Gin、GORM、PostgreSQL 16。
- 前端：React 18、TypeScript、Vite、Ant Design、ECharts。
- 部署：Docker Compose、Nginx。

## 快速启动

1. 准备环境变量并替换所有 `CHANGE_ME` 占位符：

   ```bash
   cd deploy
   cp .env.example .env
   ```

   Windows 可使用 `copy .env.example .env`。真实密码、Token、代理和私钥只能保存在本地 `.env` 或密钥管理系统中，不要提交到仓库。

2. 启动服务：

   ```bash
   docker compose up -d --build
   ```

3. 访问 `http://localhost:3000`。初始管理员用户名为 `admin`，密码来自 `SCAGENT_INIT_ADMIN_PASSWORD`；首次登录后应立即修改。

默认启用 OSV，LLM 和 Snyk 需要在页面的系统集成中另行配置。若需使用 Maven L1 动态依赖树，请确保后端运行环境已安装 JDK 和 Maven；否则会按设计降级到静态解析。

## 本地开发

前端：

```bash
cd frontend
npm ci
npm run dev -- --host 127.0.0.1 --port 3000
```

前端将 `/api` 和 `/healthz` 代理到 `http://localhost:8080`。后端需要可用的 PostgreSQL，并通过环境变量提供数据库连接和密钥：

```bash
cd backend
go run ./cmd/server
```

## 检查与测试

```bash
cd backend
go test ./...
go vet ./...

cd ../frontend
npm run lint
npm run typecheck
npm run build
```

HTTP 和浏览器验收脚本位于 `scripts/` 与 `frontend/browser_acceptance.mjs`。运行前通过 `SCAGENT_ACCEPTANCE_ADMIN_PASSWORD` 提供本地测试管理员密码，不要将真实凭据写入脚本。

## 目录

```text
backend/     Go API、扫描引擎、AI Agent 与数据库迁移
frontend/    React 工作台与浏览器验收
deploy/      Docker Compose、Nginx 与环境变量模板
docs/        架构、数据库、API、扫描引擎和前端设计文档
scripts/     本地验收工具
```

更详细的设计说明见 `docs/SCAgent-01-Architecture-and-TechStack.md` 和 `scagent_07_maven_scanner_detailed_spec.md`。
