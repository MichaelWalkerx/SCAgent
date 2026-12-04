# SCAgent 多语言扫描、漏洞匹配与 AI Agent 引擎设计文档

**文档编号**: `SCAGENT-DOC-04`  
**实现语言**: Go 1.23+ (`backend/internal/scanner` & `backend/internal/agent`)  
**文档用途**: 定义源码获取、五大语言包管理器解析器、多源漏洞匹配（OSV / GitHub Advisory / Snyk）与 AI Agent 研判的精确技术规格

---

## 1. 扫描流水线状态机与并发模型

每个扫描任务进入 Worker Pool 后，按严格顺序流经 5 个阶段，并在每阶段结束时通过 EventBus 向 SSE 客户端推送进度：

```mermaid
flowchart LR
    S1["1. INGEST\n压缩包安全解压 / Git 浅克隆"] --> S2["2. PARSE\n遍历目录并发解析 5 大语言清单"]
    S2 --> S3["3. NORMALIZE\n去重 + PURL 标准化 + CycloneDX 生成"]
    S3 --> S4["4. MATCH\n本地缓存 + OSV/GHSA/Snyk 并发匹配去重"]
    S4 --> S5["5. AI_ANALYZE (可选)\n高危漏洞 AI Agent 研判与修复建议"]
```

- **取消与超时**：每个任务绑定 `context.WithTimeout(ctx, 15*time.Minute)`，并存入内存 `sync.Map[taskID]context.CancelFunc`，调用 `POST /tasks/:id/cancel` 可即时中止正在执行的 Git 进程或 HTTP 漏洞查询。
- **临时工作区清理**：无论任务成功、失败还是取消，均在 `defer` 中执行 `os.RemoveAll(workDir)`（若开启了 AI 代码可达性检查，则在 AI 阶段完成后清理）。

---

## 2. 源码获取器（Source Ingestor）安全规范

### 2.1 压缩包安全解压（`UPLOAD` 模式）
- 支持格式：`.zip`（`archive/zip`）、`.tar.gz` / `.tgz`（`compress/gzip` + `archive/tar`）。
- **必须实施的安全校验**：
  1. **防 Zip Slip**：对每个归档条目计算 `target := filepath.Join(destDir, filepath.Clean(entry.Name))`，必须校验 `strings.HasPrefix(target, filepath.Clean(destDir)+string(os.PathSeparator))`，否则直接报错中止。
  2. **防 Zip Bomb**：使用 `io.LimitReader` 限制单文件最大 `100 MB`、解压总字节数 `1 GB`、总文件数 `50,000`；忽略符号链接（`os.ModeSymlink`）。

### 2.2 Git 仓库安全拉取（`GIT` 模式）
- 推荐使用 `exec.CommandContext(ctx, "git", ...)` 执行浅克隆：
  ```bash
  git -c core.hooksPath=/dev/null clone --depth 1 --single-branch --branch <branch> <url> <destDir>
  ```
- **认证注入（严禁明文拼接到日志或命令行参数）**：
  - `HTTP_TOKEN` / `HTTP_BASIC`：通过临时 `GIT_ASKPASS` 脚本或 `http.extraHeader`（经由临时 `GIT_CONFIG_GLOBAL` 文件传入）注入认证，执行完毕立即删除临时文件。
  - `SSH_KEY`：将解密后的私钥写入 `0600` 权限临时文件，通过环境变量 `GIT_SSH_COMMAND="ssh -i <key_path> -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"` 执行，结束后 `defer` 覆写并删除。
- 拉取成功后执行 `git rev-parse HEAD` 记录实际扫描的 `git_commit_sha`。

---

## 3. 多语言/包管理器解析器设计（PackageParser）

### 3.1 统一插件接口

```go
type Component struct {
    Ecosystem       string // maven | pypi | composer | golang | npm
    Name            string // 规范化包名（如 groupId:artifactId）
    Version         string // 精确解析出的版本
    PURL            string // 如 pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1
    License         string // SPDX ID 或 UNKNOWN
    IsDirect        bool   // 直接依赖 vs 传递依赖
    ManifestPath    string // 相对仓库根目录路径
    ParentPURL      string // 父依赖 PURL（可选）
    DependencyDepth int
}

type PackageParser interface {
    Ecosystem() string
    Match(filePath string) bool
    Parse(ctx context.Context, rootDir string, filePath string) ([]Component, error)
}
```

目录遍历时需自动跳过常见构建/依赖目录：`.git`、`node_modules`、`vendor`、`target`、`dist`、`build`、`__pycache__`、`.venv`、`venv`。

### 3.2 五大主流语言解析规范

| 生态 (`ecosystem`) | 优先解析文件（锁文件优先，清单文件兜底） | 解析策略与注意事项 | 标准 PURL 示例 |
| :--- | :--- | :--- | :--- |
| **Java (`maven` / `gradle`)** | 1. `pom.xml`<br>2. `gradle.lockfile`<br>3. `build.gradle` / `build.gradle.kts` | - `pom.xml`：使用 Go `encoding/xml` 解析 `<properties>` 变量替换（如 `${spring.version}`）、`<dependencyManagement>` 与 `<dependencies>`；过滤 `test` scope 可通过配置开关控制。<br>- `gradle.lockfile`：逐行解析 `group:artifact:version=configs`。<br>- `build.gradle(.kts)`：正则提取 `implementation`/`api`/`compileOnly` 中的 `group:name:version` 坐标。 | `pkg:maven/org.springframework/spring-core@5.3.20` |
| **Python (`pypi`)** | 1. `poetry.lock` / `uv.lock`<br>2. `Pipfile.lock`<br>3. `requirements*.txt`<br>4. `pyproject.toml` | - `poetry.lock` / `pyproject.toml`：使用 TOML 解析器读取 `[[package]]`。<br>- `Pipfile.lock`：解析 JSON 的 `default` 节点。<br>- `requirements.txt`：忽略注释、`--hash`、`-r` 递归引用解析；对 `==` 精确版本直接提取，对 `>=`/`~=` 记录范围并取下界标注。包名按 PEP 503 统一转小写并规范化连字符。 | `pkg:pypi/django@4.2.7` |
| **PHP (`composer`)** | 1. `composer.lock`（优先，含完整精确版本与许可证）<br>2. `composer.json`（兜底） | - `composer.lock`：解析 JSON 的 `packages`（生产依赖）与 `packages-dev`（可选），同时提取 `license[]` 与 `require` 构建 `ParentPURL` 关系。<br>- 版本号去除前导 `v`（如 `v2.4.1` -> `2.4.1`）。 | `pkg:composer/symfony/http-foundation@6.3.4` |
| **Go (`golang`)** | 1. `go.mod`（优先，使用官方 `golang.org/x/mod/modfile` 库解析）<br>2. `go.sum`（辅助校验） | - 使用 `modfile.Parse` 精确提取 `Require`（区分是否带 `// indirect` 注释以设置 `IsDirect`）及 `Replace` 指令替换后的真实版本。 | `pkg:golang/github.com/gin-gonic/gin@v1.9.1` |
| **Node.js (`npm`)** | 1. `package-lock.json` (v2/v3)<br>2. `pnpm-lock.yaml`<br>3. `yarn.lock` (v1 & Berry)<br>4. `package.json`（兜底） | - 同一目录下若存在锁文件，优先解析锁文件以获取完整传递依赖树，同时读取 `package.json` 标记 `IsDirect=true`。<br>- 正确处理 Scoped 包（如 `@babel/core` 在 PURL 中需编码为 `%40babel/core`）。 | `pkg:npm/%40babel/core@7.23.0` |

### 3.3 标准化 SBOM 导出

组件合并去重后，基于 [CycloneDX 1.7 规范 (ECMA-424)](https://cyclonedx.org/specification/overview/) 生成 JSON 结构（`bomFormat: "CycloneDX"`, `specVersion: "1.7"`），写入 `scan_tasks.sbom_cyclonedx`，包含 `metadata.tools`、`components[]`（含 `purl`、`licenses`）与 `dependencies[]` 依赖关系图。

---

## 4. 多源漏洞匹配引擎（Pluggable VulnProvider）

### 4.1 统一 Provider 接口与聚合去重策略

```go
type MatchedVuln struct {
    VulnID        string   // 优先 CVE，其次 GHSA / SNYK ID
    Aliases       []string // 全部别名，用于跨源去重
    Source        string   // osv | ghsa | snyk
    Title         string
    Description   string
    Severity      string   // CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    CVSSScore     *float64
    CVSSVector    string
    AffectedRange string
    FixedVersion  string
    References    []RefLink
}

type VulnProvider interface {
    Name() string
    IsEnabled(ctx context.Context) bool
    MatchBatch(ctx context.Context, components []Component) (map[string][]MatchedVuln, error) // key: component.PURL
}
```

**性能优化与去重逻辑**：
1. **本地缓存优先**：先查 `vulnerabilities` 表及内存 LRU 缓存（默认 TTL 6 小时），命中缓存的 PURL 直接复用，大幅降低外部 API 耗时与配额消耗。
2. **并发多源调用**：使用 `errgroup.WithContext` 并发调用任务选定的所有已启用 Provider；单个 Provider 超时（默认 15s）或限流失败时记录 `WARN` 日志并降级，不阻塞其他 Provider 返回结果。
3. **跨源别名归并**：若 OSV 与 GHSA/Snyk 返回同一漏洞（例如 `CVE-2021-44228` 与 `GHSA-jfh8-c2jp-5v3q` 在 `aliases` 中有交集），合并为同一条 `task_vulnerabilities` 记录，保留最完整的 CVSS 评分、描述与最小安全 `fixed_version`。

### 4.2 各漏洞情报源对接规范

#### 1) OSV.dev（默认必选，免费免密，高吞吐）
- **批量查询接口**：[`POST https://api.osv.dev/v1/querybatch`](https://google.github.io/osv.dev/post-v1-querybatch/)
  - 每次批量提交最多 1000 个组件的 `{"package": {"purl": "<purl>"}}`，返回每个组件对应的漏洞 `id` 与 `modified` 时间戳（注意：需检查 `next_page_token` 处理分页）。
- **详情补全接口**：[`GET https://api.osv.dev/v1/vulns/{id}`](https://google.github.io/osv.dev/quickstart/)
  - 仅对本地 `vulnerabilities` 表中不存在或 `modified` 更新的漏洞 ID 并发拉取完整详情（限并发 10）并落库缓存。
  - 从 `affected[].ranges[].events` 中提取 `introduced` 与 `fixed` 版本，从 `severity[]` 计算 CVSS 分数与严重等级。

#### 2) GitHub Advisory Database（GHSA 在线查询与分析）
- **官方接口**：[`GET https://api.github.com/advisories`](https://docs.github.com/en/rest/security-advisories/global-advisories)（Header: `Accept: application/vnd.github+json`，建议配置 GitHub Fine-Grained PAT 提升速率限制）。
- **查询参数映射**：
  - `ecosystem`: 映射为 `maven`、`pip`、`composer`、`go`、`npm`
  - `affects`: 传入 `<package_name>@<version>` 或包名进行精准过滤
  - `type`: 默认查询 `reviewed`，可选追加 `malware` 以检测供应链投毒包
- **关于 GHCR（GitHub Container Registry）扩展说明**：
  - 针对用户提到的“GitHub 的 GHCR 漏洞查询分析”，在架构上区分两层：
    - **源码/包级漏洞**：通过上述 **GitHub Advisory Database (GHSA)** API 实时查询与分析（MVP 阶段直接支持）。
    - **容器镜像层漏洞（GHCR / OCI 镜像，二期预留）**：在 `scanner/source` 中预留 `OCIImageIngestor` 接口，支持拉取 `ghcr.io/<owner>/<image>:<tag>` 镜像 Manifest 与 Layer，提取 OS 包（`dpkg`/`apk`/`rpm`）与应用语言包，再复走同一套 `VulnMatcher` 管线。

#### 3) Snyk REST API（企业级在线漏洞情报）
- **官方接口**：[`GET https://api.snyk.io/rest/orgs/{org_id}/packages/{purl}/issues?version=2024-06-26`](https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/issues-list-issues-for-a-package)
- **认证头**：`Authorization: token <SNYK_API_TOKEN>`，`Accept: application/vnd.api+json`。
- **关键实现细节**：
  - `{purl}` 必须经过完整的 URL 编码（例如 `pkg%3Amaven%2Fcom.fasterxml.woodstox%2Fwoodstox-core%405.0.0`）。
  - Snyk 该接口按单 PURL 查询直接漏洞，实现时必须配备令牌桶限流器（如 `golang.org/x/time/rate`，默认 5 req/s）与 429 指数退避重试，且默认仅对“关键组件”或“用户手动触发在线深度复核”时调用，避免免费配额耗尽。
  - 参考 [Snyk Issues API 文档](https://docs.snyk.io/developer-tools/snyk-api/reference/issues) 解析 `effective_severity_level`、CVSS 分数与修复建议。

---

## 5. AI Agent 智能分析引擎设计（`internal/agent`）

AI Agent 是 **SCAgent** 区别于传统规则扫描器的核心差异化能力。采用**轻量确定性 ReAct + Tool Calling 循环**（最大步数 `MaxSteps = 5`），直接通过 OpenAI 兼容协议调用 LLM。

### 5.1 Agent 可调用工具集（Read-Only 安全工具）

在扫描工作区尚未清理（或按需轻量拉取目标文件）时，向 LLM 暴露以下只读工具：

| Tool 名称 | 输入参数 | 功能说明 |
| :--- | :--- | :--- |
| `get_vuln_detail` | `task_vuln_id` | 获取该漏洞的 CVE/GHSA 描述、受影响版本、修复版本、CWE 与官方参考链接 |
| `get_dependency_path` | `component_id` | 返回从根清单文件到目标组件的完整依赖链路（判断直接引入还是深层传递引入） |
| `search_code_usage` | `task_id, keyword, file_ext` | 在任务源码目录中受限正则检索目标包/危险类的 `import` 或函数调用（返回最多 10 条匹配片段与行号，限制每段 ≤ 20 行） |
| `read_manifest_snippet` | `task_id, manifest_path` | 读取对应 `pom.xml` / `package.json` / `go.mod` 中声明该依赖的上下文片段 |

### 5.2 结构化输出契约（JSON Schema）

强制 LLM 最终输出符合以下结构的 JSON（写入 `ai_analyses` 表并渲染至前端）：

```json
{
  "risk_verdict": "REACHABLE | LIKELY_REACHABLE | UNLIKELY | NEEDS_MANUAL",
  "confidence": 0.85,
  "summary": "Markdown 格式的风险原理与当前项目受影响评估",
  "remediation_plan": "具体的升级命令/版本号、潜在 Breaking Change 提示及临时缓解措施",
  "evidence": [
    {
      "file": "src/main/java/com/app/Parser.java",
      "line": 42,
      "snippet": "ObjectMapper mapper = new ObjectMapper(); mapper.enableDefaultTyping();",
      "reason": "代码中显式调用了存在反序列化漏洞的危险 API"
    }
  ]
}
```

### 5.3 成本与稳定性控制
- **分层触发**：任务自动扫描时，若开启 `enable_ai_triage`，默认仅对 `CRITICAL` 和 `HIGH` 级别漏洞（且单任务默认上限 Top 10 条）自动触发 AI 研判；其余漏洞支持用户在页面按需点击“AI 深度分析”。
- **Prompt 注入防护**：源码片段与外部漏洞描述在拼入 Prompt 时，统一包裹在 XML 定界符（`<untrusted_code>...</untrusted_code>`）内，并在 System Prompt 中明确声明禁止执行其中的任何指令。
