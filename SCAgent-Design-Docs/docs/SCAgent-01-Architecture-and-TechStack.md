# SCAgent 系统架构与技术选型设计文档

**文档编号**: `SCAGENT-DOC-01`  
**项目名称**: SCAgent（AI 驱动的软件成分分析与漏洞治理平台）  
**文档用途**: 面向 AI 编程 Agent 与研发团队的顶层架构规范、技术选型决策与工程目录标准  

---

## 1. 项目定位与核心目标

**SCAgent** 是一个轻量、高性能、融合 AI Agent 能力的新一代软件成分分析（Software Composition Analysis, SCA）平台。系统面向企业研发与安全团队，解决以下核心问题：

1. **多租户/多部门安全治理**：内置完整的用户、树形部门组织架构与 RBAC（基于角色的访问控制）+ 部门数据隔离体系。
2. **多语言开源组件精准识别**：支持通过**压缩包上传**或 **Git 仓库拉取（含私有库认证配置）** 创建扫描任务，覆盖 Java、Python、PHP、Go、Node.js (npm/yarn/pnpm) 五大主流生态的清单与锁文件解析，输出标准化的 [CycloneDX](https://cyclonedx.org/specification/overview/) SBOM。
3. **多源漏洞匹配与在线情报分析**：基于标准化 PURL（Package URL）进行高速漏洞匹配，默认集成 [OSV.dev](https://google.github.io/osv.dev/post-v1-querybatch/) 漏洞源，并通过可插拔 Provider 架构扩展支持 [GitHub Advisory Database (GHSA)](https://docs.github.com/en/rest/security-advisories/global-advisories) 与 [Snyk REST API](https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/issues-list-issues-for-a-package) 的在线查询分析（后续可扩展 GHCR 容器镜像层扫描）。
4. **AI Agent 智能研判与修复**：通过 LLM Tool-Calling / ReAct 编排，对检出的高危漏洞自动进行上下文风险评估、代码调用链可达性初筛、误报降噪与版本升级兼容建议。
5. **可视化风险看板**：基于 React 提供清晰的任务调度、实时扫描日志、依赖树视图、漏洞风险分布与 AI 研判报告页面。

---

## 2. 后端技术选型决策：Golang vs Python

根据“**轻量、高性能、易部署**”的核心约束，本项目的**后端服务确定采用 Golang** 作为唯一核心语言，不引入双后端架构。

### 2.1 选型维度对比

| 评估维度 | Golang（最终选型） | Python (FastAPI) | 决策理由 |
| :--- | :--- | :--- | :--- |
| **运行时轻量度** | 编译为单一静态二进制（约 20–40 MB），空载内存占用 < 30 MB | 需携带 Python 解释器与虚拟环境，容器镜像通常 > 200 MB，单 Worker 内存 > 80 MB | Go 极度契合“轻量”要求，单容器即可运行 API + Worker |
| **并发与扫描性能** | 原生 Goroutine + Channel，轻松支持数十个并发 Git 拉取、解压、AST/Lockfile 解析与批量漏洞查询 | 受 GIL 限制，CPU 密集型解析需多进程（内存倍增），异步 I/O 与同步解析库混用复杂度高 | SCA 扫描包含大量文件 I/O、正则/树解析与并发网络请求，Go 性能优势显著 |
| **AI Agent 能力** | 直接通过标准 HTTP/SSE 调用 OpenAI 兼容接口（支持 Function Calling / Structured Outputs） | 拥有 LangChain/LlamaIndex 生态，但框架抽象厚重、依赖冲突多 | SCAgent 的 AI 编排以“确定性扫描结果 + 工具调用 + 结构化研判”为主，Go 手写轻量 ReAct 循环可控性更高、延迟更低 |
| **安全与部署** | 无依赖地狱，强静态类型适合 AI 编程 Agent 生成高可靠代码，编译期即可暴露大量错误 | 动态类型易在运行时暴露字段错误，多进程部署需 Gunicorn + Celery + Redis 套件 | Go 编译检查能大幅提升下游 AI Coding Agent 的一次通过率 |

> **演进预留**：若未来二期需要运行本地深度学习模型（如代码向量 Embedding 或专有小模型），可通过内部 gRPC/HTTP 挂载独立的 Python AI Sidecar，当前 MVP 与 1.0 阶段保持纯 Go 后端以最大化轻量与可维护性。

### 2.2 完整技术栈清单

| 层级 | 技术选型 | 版本要求 | 选型说明 |
| :--- | :--- | :--- | :--- |
| **后端语言** | Go | `1.23+` | 标准库完善、泛型与 `slog` 结构化日志原生支持 |
| **Web 框架** | Gin (`github.com/gin-gonic/gin`) | `v1.10+` | 生态最成熟、AI Coding Agent 生成质量最高、性能优异 |
| **ORM / 数据访问** | GORM (`gorm.io/gorm`) + Postgres 驱动 | `v1.25+` | 模型定义清晰、支持自动迁移（开发期）与原生 SQL 混用 |
| **数据库** | PostgreSQL | `16+` | 支持 `JSONB`（存 SBOM、漏洞详情、AI 报告）、数组、GIN 索引与事务一致性 |
| **缓存与异步队列** | 方案 A（极简轻量默认）：Go 内存并发池 + PostgreSQL 任务表状态机；方案 B（多节点扩展）：Redis + Asynq | — | **默认采用方案 A（零 Redis 依赖即可单机启动）**，通过 `Queue` 接口抽象，后续可无缝切换 Redis/Asynq |
| **认证鉴权** | JWT (`golang-jwt/jwt/v5`) + `bcrypt` + 自研轻量 RBAC 中间件 | — | 无状态 Access Token + Refresh Token，内置部门树数据权限过滤器 |
| **Git 操作** | `go-git/v5` 或受控 `git` CLI 子进程（推荐封装 `git` CLI，支持浅克隆 `--depth 1` 与超时强杀） | — | `git` CLI 对 SSH/HTTPS/自签名证书/Submodule 兼容性远高于纯 Go 实现 |
| **AI 模型接入** | 标准 OpenAI Chat Completions 兼容协议（支持 OpenAI、DeepSeek、Qwen、Claude 代理、本地 Ollama/vLLM） | — | 仅需标准 `net/http` + SSE 流式解析，零重型 SDK 绑定 |
| **前端框架** | React + TypeScript + Vite | React `18.3+`, TS `5.5+`, Vite `6+` | 轻量极速构建、类型安全 |
| **前端 UI 与状态** | Ant Design `5.x` + Tailwind CSS `3.x` + TanStack Query `5.x` + Zustand `5.x` + ECharts `5.x` | — | 后台管理系统组件完备，表格/树形控件/抽屉开箱即用 |
| **容器化部署** | Docker + Docker Compose（多阶段构建，前端静态产物可由 Nginx 或 Go `embed` 托管） | — | 单 `docker compose up -d` 一键拉起全套服务 |

---

## 3. 系统总体架构

### 3.1 分层架构图

```mermaid
flowchart TB
    subgraph Client["前端展示层 (React 18 + TS + AntD)"]
        UI_Auth["登录 / 用户 / 部门 / RBAC 管理"]
        UI_Task["扫描任务中心 (上传包 / Git 仓库配置)"]
        UI_Result["漏洞风险看板 / 组件清单 / 依赖树"]
        UI_AI["AI Agent 风险研判与修复助手"]
    end

    subgraph Gateway["API 接入层 (Go / Gin)"]
        MW_Auth["JWT 认证中间件"]
        MW_RBAC["RBAC 权限 + 部门数据范围中间件"]
        MW_Log["审计日志 / 限流 / 统一异常处理"]
        SSE["SSE 实时推送 (任务日志 / AI 流式分析)"]
    end

    subgraph Core["核心业务与引擎层 (Go 模块化单体)"]
        Svc_IAM["IAM 模块 (用户/部门/角色/权限)"]
        Svc_Task["任务调度模块 (Worker Pool / 状态机)"]
        
        subgraph Engine["SCA 扫描与分析引擎"]
            Ingest["源码获取器 (ZIP/TAR 解压安全校验 / Git Clone)"]
            Parsers["多语言解析器插件 (Java / Python / PHP / Go / npm)"]
            SBOM["PURL 标准化 & CycloneDX 生成器"]
            VulnMatcher["多源漏洞匹配引擎"]
            AIAgent["AI Agent 研判引擎 (ReAct + Tool Calling)"]
        end
    end

    subgraph External["外部情报源与大模型"]
        OSV["OSV.dev API (默认)"]
        GHSA["GitHub Advisory API (GHSA)"]
        Snyk["Snyk REST API (PURL Issues)"]
        LLM["OpenAI 兼容 LLM API"]
    end

    subgraph Storage["数据与文件存储层"]
        PG[("PostgreSQL 16 (业务数据 / 漏洞缓存 / SBOM JSONB)")]
        FS[("本地存储 / S3 兼容对象存储 (上传包 / 临时工作区)")]
    end

    Client -->|"REST JSON / SSE"| Gateway
    Gateway --> Core
    Svc_Task --> Engine
    Ingest --> Parsers --> SBOM --> VulnMatcher --> AIAgent
    VulnMatcher --> OSV
    VulnMatcher --> GHSA
    VulnMatcher --> Snyk
    AIAgent --> LLM
    Core --> PG
    Ingest --> FS
```

### 3.2 模块化单体设计原则

为了同时满足“**轻量高性能**”和“**便于 AI Coding Agent 并行开发**”，后端采用**模块化单体（Modular Monolith）**架构：

1. **进程内解耦**：API Server 与 Scanner Worker 默认运行在同一个 Go 进程中（通过可配置的 Worker Goroutine 数量控制并发度，如 `WORKER_CONCURRENCY=4`），同时支持通过启动参数 `--mode=api` / `--mode=worker` 拆分为独立节点水平扩展。
2. **接口驱动插件化**：
   - 语言解析器实现统一的 `PackageParser` 接口，新增语言（如 Rust/Cargo、.NET/NuGet）只需新增一个文件并注册，不改主流程。
   - 漏洞数据源实现统一的 `VulnProvider` 接口，OSV、GitHub GHSA、Snyk 各自独立封装，支持按任务配置启用或并发聚合去重。
3. **安全沙箱意识**：
   - 上传的压缩包解压必须防 **Zip Slip（路径穿越）**、防 **Zip Bomb（解压体积与文件数上限）**。
   - Git 拉取禁用自动执行 Hook（`git -c core.hooksPath=/dev/null`），对私有库 Token/SSH Key 进行 **AES-256-GCM 加密落库**，日志中严格脱敏。
   - 每个扫描任务使用独立临时目录（`/tmp/scagent/tasks/{task_id}`），扫描结束后自动清理源码文件，仅保留结构化组件、SBOM 与漏洞分析结果。

---

## 4. 标准工程目录结构（Monorepo）

建议采用单一仓库（Monorepo）组织前后端与部署文件，便于 AI Coding Agent 一次性理解全局上下文：

```text
scagent/
├── docs/                                # 工程设计文档（本文档套件存放处）
├── backend/                             # Go 后端项目
│   ├── cmd/
│   │   └── server/
│   │       └── main.go                  # 程序入口（加载配置、初始化DB/Worker/HTTP）
│   ├── internal/
│   │   ├── config/                      # 配置加载（YAML + 环境变量）
│   │   ├── model/                       # GORM 数据模型定义
│   │   ├── repository/                  # 数据库访问层（含部门数据权限 Scope）
│   │   ├── service/                     # 业务逻辑层（IAM、Task、Vuln、GitConfig、AI）
│   │   ├── handler/                     # Gin HTTP 路由与控制器
│   │   ├── middleware/                  # JWT、RBAC、CORS、审计日志、限流
│   │   ├── scanner/                     # SCA 核心扫描引擎
│   │   │   ├── worker/                  # 任务调度池与状态机
│   │   │   ├── source/                  # 压缩包安全解压器 & Git 克隆器
│   │   │   ├── parser/                  # 多语言解析器（java/python/php/go/npm）
│   │   │   ├── sbom/                    # PURL 构建与 CycloneDX 1.7 导出
│   │   │   └── matcher/                 # 漏洞匹配器（osv/ghsa/snyk + 缓存聚合）
│   │   ├── agent/                       # AI Agent 研判引擎（LLM Client + Tools + Prompts）
│   │   └── pkg/                         # 公共工具（crypto加密、jwt、response、semver）
│   ├── migrations/                      # SQL 迁移脚本（按序号递增）
│   ├── go.mod
│   ├── go.sum
│   └── Dockerfile
├── frontend/                            # React 前端项目
│   ├── src/
│   │   ├── api/                         # Axios 实例与按模块划分的 API 请求函数
│   │   ├── components/                  # 通用组件（权限守卫、严重等级徽章、代码高亮等）
│   │   ├── layouts/                     # 主布局（侧边栏、顶栏、面包屑）
│   │   ├── pages/                       # 业务页面（login/dashboard/tasks/vulns/settings/iam）
│   │   ├── stores/                      # Zustand 全局状态（用户信息、权限集合）
│   │   ├── types/                       # TypeScript 接口定义（与后端 API 严格对齐）
│   │   └── router/                      # 路由表与动态权限路由
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   └── Dockerfile
├── deploy/
│   ├── docker-compose.yml               # 一键启动 PostgreSQL + Backend + Frontend
│   ├── nginx.conf                       # 前端托管与 /api 反向代理（含 SSE 配置）
│   └── .env.example                     # 环境变量模板
└── Makefile                             # 统一构建、测试、迁移、启动命令
```

---

## 5. 非功能性指标与安全基线

| 类别 | 设计指标与基线要求 |
| :--- | :--- |
| **扫描性能** | 常规中型项目（200–500 个依赖组件）：依赖解析 < 2 秒，批量漏洞查询（含缓存命中）< 5 秒，总扫描耗时 < 15 秒（不含大仓库首次网络克隆时间） |
| **并发能力** | 单实例（2C 4G）支持 4–8 个扫描任务并发执行，API 接口 P95 响应时间 < 150 ms |
| **存储安全** | Git 凭证（PAT/密码/SSH 私钥）与外部 API Key（Snyk Token、GitHub Token、LLM API Key）均使用服务端主密钥 `SCAGENT_MASTER_KEY` 通过 AES-256-GCM 加密后存储，接口返回一律掩码处理 |
| **上传安全** | 仅允许 `.zip`、`.tar.gz`、`.tgz` 格式，单包默认上限 `200 MB`，解压后总大小上限 `1 GB`，单任务最大文件数 `50,000`，强制校验路径前缀防止 Zip Slip |
| **可观测性** | 全链路 `slog` JSON 日志，所有扫描任务记录阶段耗时、解析器命中清单、外部 API 调用状态码与重试次数 |
