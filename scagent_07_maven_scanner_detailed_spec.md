# SCAgent Maven 项目双引擎组件扫描详细设计文档

**文档编号**: `SCAGENT-DOC-07`  
**适用模块**: `backend/internal/scanner/parser/maven` & `backend/internal/agent/maven`  
**实现语言**: Go 1.23+  
**文档用途**: 面向下游 AI 编程 Agent 的 Maven 扫描全链路开发规范，涵盖**纯代码确定性三级解析（L1 `mvn` → L2 静态 POM + `deps.dev` → L3 离线兜底）**与 **AI Agent 增强分析（残缺补全 / 可达性研判 / 修复补丁）**

---

## 1. 设计原则与总体流水线

Maven 组件扫描严格遵循**“确定性优先、AI 补短板、置信度可溯源”**三大原则：
1. **绝不让 AI 猜测确定性依赖树**：凡是可通过 `mvn` 或公开元数据 API（`deps.dev`）精确还原的传递依赖，一律由纯 Go 代码确定性完成，确保 0 幻觉、低延迟、低成本。
2. **三级降级确保 100% 出结果**：无论目标项目是标准可编译项目、缺少私服凭证的半离线项目，还是残缺片段上传包，均有对应层级承接，不因构建失败而中断扫描。
3. **来源标记与置信度隔离**：每个检出组件必须记录 `resolution_source`（`MVN_TREE` / `STATIC_POM` / `DEPS_DEV` / `AI_INFERRED`），AI 推测出的残缺坐标在数据库与前端显式标注，不与确定性结果混淆。

### 1.1 端到端流程图

```mermaid
flowchart TB
    Start["输入: 任务临时源码目录 workDir"] --> Discover["Step 1: 发现全部 pom.xml\n识别多模块 & 内部 GAV 集合"]
    Discover --> CheckMvn{"是否启用 mvn CLI\n且环境可用?"}

    CheckMvn -->|"是"| L1["L1 动态构建解析\nmvn dependency:tree -DoutputType=json"]
    L1 --> L1OK{"mvn 执行成功?"}
    L1OK -->|"是 (最高精度)"| Merge["Step 3: 坐标标准化 (PURL)\n剔除内部模块 + 生成 CycloneDX"]

    CheckMvn -->|"否"| L2Static["L2-A 纯 Go 静态解析\n合并 parent / properties / BOM"]
    L1OK -->|"失败/超时 (记录 WARN 降级)"| L2Static

    L2Static --> L2DepsDev{"允许外网访问\ndeps.dev API?"}
    L2DepsDev -->|"是"| Expand["L2-B 并发调用 deps.dev GetDependencies\n展开公网开源包传递依赖图"]
    L2DepsDev -->|"否 (纯离线)"| L3["L3 离线兜底\n保留静态坐标 (static_partial)"]

    Expand --> CheckMissing{"是否存在未解析版本\n(空版本或残留 ${...})?"}
    L3 --> CheckMissing

    CheckMissing -->|"是 & 开启 AI"| AI1["AI-1 残缺坐标补全\n结合 CI/Dockerfile/源码反推 (AI_INFERRED)"]
    CheckMissing -->|"否"| Merge
    AI1 --> Merge

    Merge --> Match["Step 4: 多源漏洞匹配\nOSV.dev + GHSA + Snyk"]
    Match --> AI2["Step 5: AI-2 可达性研判 & AI-3 修复补丁\n针对 CRITICAL/HIGH 漏洞分析调用链与 pom diff"]
```

---

## 2. 目录结构与核心 Go 数据模型

### 2.1 代码模块划分

```text
backend/internal/scanner/parser/maven/
├── types.go              # 核心结构体、配置项与枚举定义
├── scanner.go            # MavenScanner 主编排器（L1 -> L2 -> L3 -> AI-1 降级调度）
├── discovery.go          # 多模块拓扑发现、内部模块 GAV 收集
├── mvn_runner.go         # L1: 受控执行 mvn dependency:tree 及 JSON 树反序列化
├── pom_parser.go         # L2-A: 纯 Go XML 解析、parent 继承、properties 递归替换、BOM 展开
├── depsdev_client.go     # L2-B: deps.dev v3 GetDependencies 并发客户端与本地缓存
├── ai_resolver.go        # AI-1: 残缺坐标 AI 补全调用封装
├── normalizer.go         # PURL 标准化、scope 过滤、去重与父子链路组装
└── scanner_test.go       # 6 类核心场景单元测试与 Fixture
```

### 2.2 核心数据结构（`types.go`）

```go
package maven

type ResolutionSource string

const (
	SourceMvnTree   ResolutionSource = "MVN_TREE"    // L1: mvn dependency:tree 精确结果
	SourceStaticPOM ResolutionSource = "STATIC_POM"  // L2-A: 静态 pom.xml 直接解析
	SourceDepsDev   ResolutionSource = "DEPS_DEV"    // L2-B: deps.dev API 展开的传递依赖
	SourceAIInferred ResolutionSource = "AI_INFERRED" // AI-1: AI 结合上下文补全的残缺版本
)

type ScanOptions struct {
	EnableMvnCLI     bool   // 默认 true
	MvnBinary        string // 默认 "mvn"
	MvnTimeoutSec    int    // 默认 180 秒
	SettingsXMLPath  string // 可选：企业私服 settings.xml 路径
	IncludeTestScope bool   // 默认 false（过滤 test 作用域）
	EnableDepsDev    bool   // 默认 true（L2 在线展开传递依赖）
	DepsDevBaseURL   string // 默认 "https://api.deps.dev/v3"
	DepsDevConc      int    // 默认 8（并发请求数）
	EnableAIResolve  bool   // 默认 true（仅对残缺坐标触发 AI-1）
}

type ResolvedComponent struct {
	GroupID          string
	ArtifactID       string
	Version          string
	Scope            string           // compile | runtime | provided | test | system
	PURL             string           // pkg:maven/<groupId>/<artifactId>@<version>
	ManifestPath     string           // 相对仓库根目录的 pom.xml 路径
	ParentPURL       string           // 直接父依赖 PURL，直接依赖为空
	Depth            int              // 1 = 直接依赖, >=2 = 传递依赖
	IsDirect         bool
	ResolutionSource ResolutionSource // 明确标注来源
	Confidence       float64          // 确定性结果=1.0, AI_INFERRED=0.0~0.95
	UnresolvedReason string           // 若版本号缺失，记录原因供 AI-1 或前端提示
}

type ScanResult struct {
	ModeUsed     string              // "L1_MVN_TREE" | "L2_STATIC_DEPSDEV" | "L3_STATIC_ONLY"
	DowngradeMsg string              // 若发生降级，记录 L1 失败摘要
	Components   []ResolvedComponent
	InternalGAVs map[string]struct{} // 本仓库内部多模块 GAV，不计入开源漏洞扫描
}
```

### 2.3 数据库增量迁移（`migrations/002_maven_component_meta.sql`）

与 `SCAgent-02-Database-and-RBAC.md` 对齐，为 `task_components` 增加来源与作用域字段：

```sql
ALTER TABLE task_components
    ADD COLUMN IF NOT EXISTS scope             VARCHAR(16) NOT NULL DEFAULT 'compile',
    ADD COLUMN IF NOT EXISTS resolution_source VARCHAR(32) NOT NULL DEFAULT 'STATIC_POM',
    ADD COLUMN IF NOT EXISTS confidence        NUMERIC(3,2) NOT NULL DEFAULT 1.00;

CREATE INDEX IF NOT EXISTS idx_task_components_source ON task_components(task_id, resolution_source);
```

---

## 3. 第一部分：纯代码确定性分析引擎（L1 → L2 → L3）

### 3.1 Step 0：多模块拓扑发现（`discovery.go`）
1. 递归遍历 `workDir`，跳过 `.git`、`target`、`node_modules`、`build` 目录，收集所有 `pom.xml`。
2. 轻量解析每个 `pom.xml` 的 `<groupId>`（为空时继承 `<parent><groupId>`）、`<artifactId>`、`<version>`（为空时继承 `<parent><version>`）与 `<modules><module>`。
3. 将所有本地子模块的 `groupId:artifactId` 写入 `InternalGAVs` 集合，后续阶段遇到内部模块依赖时**保留其子节点穿透，但剔除内部模块本身**，防止把公司自研模块误报给外部漏洞库。

### 3.2 L1：动态构建解析 `mvn dependency:tree`（`mvn_runner.go`）

参考 [Apache Maven Dependency Plugin `dependency:tree`](https://maven.apache.org/plugins/maven-dependency-plugin/tree-mojo.html) 与[官方输出格式规范](https://maven.apache.org/plugins/maven-dependency-plugin/examples/tree-mojo.html)，使用 JSON 格式输出依赖树，避免解析易碎的文本缩进。

* **执行命令模板**：
  ```bash
  mvn -B -q \
    org.apache.maven.plugins:maven-dependency-plugin:3.8.1:tree \
    -DoutputType=json \
    -DoutputFile=scagent-dep-tree.json \
    -DappendOutput=false \
    [-s <SettingsXMLPath>]
  ```
* **安全与稳定性约束**：
  1. 使用 `exec.CommandContext` 绑定 `MvnTimeoutSec` 超时（默认 180s），超时后杀掉整个进程组（`Setpgid: true` + `syscall.Kill(-pgid, syscall.SIGKILL)`）。
  2. 仅执行 `dependency:tree` 目标，**严禁执行 `compile` / `test` / `package`**，降低恶意 `pom.xml` 触发任意构建插件执行的风险。
  3. 隔离本地仓库缓存目录：可通过 `-Dmaven.repo.local=/data/scagent/m2-cache` 复用公共缓存提速（多并发下建议加文件锁或独立子目录）。
  4. 多模块项目在每个子模块目录下都会生成各自的 `scagent-dep-tree.json`，执行完毕后递归收集所有 `scagent-dep-tree.json` 并反序列化递归树节点（`groupId`、`artifactId`、`version`、`scope`、`children[]`）。
* **降级判定条件**：当 `mvn` 二进制不存在、退出码非 0、超时或未生成任何有效 JSON 文件时，截取 stderr 最后 500 字符写入 `DowngradeMsg`，自动无缝切换至 **L2**。

### 3.3 L2-A：纯 Go 静态 POM 解析（`pom_parser.go`）

严格遵循 [Apache Maven POM 4.0.0 规范](https://maven.apache.org/pom.html) 与 [Maven 依赖机制](https://maven.apache.org/guides/introduction/introduction-to-dependency-mechanism.html)，按以下顺序解析：

1. **构建本地继承链**：对每个 `pom.xml`，依据 `<parent><relativePath>`（默认 `../pom.xml`）或本地 `InternalGAVs` 映射向上追溯父 POM，形成 `[RootParent, ..., CurrentPOM]` 列表。
2. **属性字典合并（Properties Resolution）**：
   * 自顶向下合并所有 `<properties>`，子 POM 覆盖父 POM。
   * 注入内置隐式属性：`project.groupId`、`project.artifactId`、`project.version`、`project.parent.groupId`、`project.parent.version`、`pom.version`。
   * 实现递归占位符替换函数 `resolveProp(val, props, maxDepth=10)`：循环替换 `${key}`，检测循环引用或超过深度 10 时停止并保留原占位符供后续识别。
3. **版本管理表构建（`<dependencyManagement>` + BOM）**：
   * 自顶向下收集父子 POM 的 `<dependencyManagement><dependencies>`，按 `groupId:artifactId` 存入 `managedVersions` Map。
   * 若遇到 `<type>pom</type>` 且 `<scope>import</scope>` 的 BOM（例如 `spring-boot-dependencies`），且开启在线解析时，按需从 Maven Central（`https://repo1.maven.org/maven2/{groupPath}/{artifact}/{version}/{artifact}-{version}.pom`）拉取该 BOM 的 `.pom` XML（仅几 KB，带本地 PostgreSQL/内存缓存）并递归提取其 `<dependencyManagement>`。
4. **依赖提取与排除收集**：
   * 解析 `<dependencies>` 列表，对 `version` 为空的项依次从 `managedVersions` 回填。
   * 记录每个直接依赖声明的 `<exclusions>`（`groupId:artifactId` 集合，支持 `*` 通配符），传递给 L2-B 展开时过滤。
   * 默认忽略 `scope == "test"`（除非 `IncludeTestScope == true`）及 `optional == "true"` 的依赖。

### 3.4 L2-B：基于 `deps.dev` API 确定性展开传递依赖（`depsdev_client.go`）

对于 L2-A 拿到的所有**版本号已确定且非内部模块**的直接依赖，使用 Go 并发调用 Google 免费免密的 [deps.dev v3 API (`GetDependencies`)](https://docs.deps.dev/api/v3/)（参考 [google/deps.dev](https://github.com/google/deps.dev) 官方示例）：

* **接口地址**：
  ```text
  GET https://api.deps.dev/v3/systems/maven/packages/{url.PathEscape(groupId + ":" + artifactId)}/versions/{url.PathEscape(version)}:dependencies
  ```
  示例：`https://api.deps.dev/v3/systems/maven/packages/org.springframework%3Aspring-webmvc/versions/5.3.17:dependencies`
* **响应解析规则**：
  * 返回 JSON 包含 `nodes[]`（每个节点含 `versionKey.name`、`versionKey.version`、`relation`：`SELF`/`DIRECT`/`INDIRECT`）和 `edges[]`（`fromNode` -> `toNode`）。
  * 按 `edges[]` 构建父子链路 `ParentPURL` 与 `Depth`，同时应用直接依赖上声明的 `<exclusions>` 剔除被排除的子树。
  * 所有通过此接口展开的传递依赖统一标记 `ResolutionSource = SourceDepsDev`、`Confidence = 1.0`。
* **缓存与容错**：
  * 以 `maven:<groupId>:<artifactId>:<version>` 为 Key 缓存展开结果（TTL 24 小时），避免不同任务重复请求。
  * 使用 `errgroup` + 信号量限制并发（默认 `DepsDevConc = 8`），单请求超时 10 秒。
  * 返回 `404`（通常是企业内部私有二方包）或网络不可达时，静默跳过展开，保留 L2-A 的直接依赖记录并标记降级至 L3。

---

## 4. 第二部分：AI Agent 增强分析引擎

AI 层在纯代码层的基础上解决三类“需要语义理解与代码上下文”的高价值问题，采用标准 OpenAI 兼容协议（Tool Calling + JSON Structured Output）。

### 4.1 AI-1：残缺 POM 坐标补全（`ai_resolver.go` — 仅按需触发）

* **触发条件（严格门控）**：仅当 L2 解析结束后，仍有组件满足 `version == ""` 或 `strings.Contains(version, "${")`（例如版本由动态 Profile、外部私有父 POM 或构建脚本注入），且该任务开启了 `EnableAIResolve`。**版本号已确定的组件严禁进入 AI-1**。
* **输入上下文（只读工具/切片）**：
  1. 包含缺失依赖的 `pom.xml` 关键片段（`<parent>`、`<properties>`、目标 `<dependency>`，限制 ≤ 3000 字符）。
  2. 仓库根目录的 CI/构建文件摘要（如 `Dockerfile`、`.gitlab-ci.yml`、`Jenkinsfile` 中的 `-Dversion=...` 或 `FROM maven:...`）。
  3. 项目源码中该组件对应包路径的 2–3 条 `import` 样例。
* **强制输出 Schema**：
  ```json
  {
    "resolved_items": [
      {
        "group_id": "com.example",
        "artifact_id": "legacy-sdk",
        "inferred_version": "2.4.0",
        "confidence": 0.75,
        "evidence": "Dockerfile 中指定了 spring-boot 2.7 基线，且源码使用了 2.4.0 引入的 FooClient.builder() 方法"
      }
    ]
  }
  ```
* **落库约束**：写入 `task_components` 时强制设置 `resolution_source = 'AI_INFERRED'`、`confidence = inferred.confidence`；若模型返回 `confidence < 0.5`，则放弃采纳该版本，仅保留“版本未知”告警。

### 4.2 AI-2：Java 漏洞可达性研判（Reachability Triage）

在多源漏洞匹配（[OSV.dev](https://google.github.io/osv.dev/post-v1-querybatch/) + [GitHub Advisory (GHSA)](https://docs.github.com/en/rest/security-advisories/global-advisories) + [Snyk REST API](https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/issues-list-issues-for-a-package)）完成后，针对 `CRITICAL` / `HIGH` 漏洞（单任务默认自动分析 Top 10，其余支持手动点击触发），执行 ReAct 循环（`MaxSteps = 5`）：

* **Java 专属只读工具集**：
  * `get_dependency_path(component_id)`：返回从根 `pom.xml` 到漏洞组件的完整引入链（判断是否为传递依赖）。
  * `search_java_code(keyword, max_results=10)`：在 `src/main/java` 中搜索漏洞组件的关键包名、受影响类名或危险方法名（跳过 `src/test/java`），返回文件路径、行号与上下文 5 行代码。
  * `search_java_config(keyword)`：搜索 `application*.yml` / `application*.properties` / `web.xml`（例如判断 Spring 配置或日志配置文件 `log4j2.xml` 是否启用了受影响特性）。
* **研判输出**：写入 `ai_analyses` 表，输出 `risk_verdict`（`REACHABLE` / `LIKELY_REACHABLE` / `UNLIKELY` / `NEEDS_MANUAL`）、`confidence`、命中证据代码片段与风险解读。

### 4.3 AI-3：升级兼容性与 `pom.xml` 修复补丁生成

在 AI-2 研判的同时，结合当前 `pom.xml` 的 JDK 版本（`maven.compiler.source` / `java.version`）与 Spring Boot 主版本，输出可直接落地的修复方案：
* **直接依赖漏洞**：给出最小安全版本号及 `<dependency>` 修改 diff，提示潜在的 Major Version Breaking Change。
* **传递依赖漏洞**：优先给出通过父级 `<dependencyManagement>` 锁定安全版本，或在引入方添加 `<exclusion>` 并显式声明安全版本的 `pom.xml` diff。

---

## 5. 坐标标准化与 SBOM 输出规范（`normalizer.go`）

1. **PURL 格式**：`pkg:maven/<groupId>/<artifactId>@<version>`（注意：`groupId` 与 `artifactId` 之间使用 `/` 而非 `:`，例如 `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`）。
2. **去重合并规则**：同一任务中，若同一 `ManifestPath` + `PURL` 出现多次，按优先级保留：`MVN_TREE > STATIC_POM > DEPS_DEV > AI_INFERRED`，且若同时存在直接依赖与传递依赖路径，优先标记 `IsDirect = true`。
3. **SBOM 映射**：按 [CycloneDX 1.7](https://cyclonedx.org/specification/overview/) 规范输出 `components[]` 与 `dependencies[]`，并在自定义 `properties` 中写入 `scagent:resolution_source` 与 `scagent:scope` 便于审计追踪。

---

## 6. 下游 AI Agent 验收测试清单（Definition of Done）

实现完成后，必须在 `backend/internal/scanner/parser/maven/scanner_test.go` 中覆盖以下 6 组自动化测试用例并通过 `go test -v ./internal/scanner/parser/maven/...`：

| 用例编号 | 测试场景 | 预期断言 |
| :--- | :--- | :--- |
| `T1` | 标准单模块 Maven 项目（Mock/真实 `mvn dependency:tree` JSON 输出） | `ModeUsed == "L1_MVN_TREE"`，直接依赖 `Depth=1`，传递依赖 `Depth>=2` 且 `ParentPURL` 链路完整，`ResolutionSource == "MVN_TREE"` |
| `T2` | `mvn` 执行失败/超时自动降级 | 捕获失败原因写入 `DowngradeMsg`，无缝降级至 L2 且不返回扫描失败错误 |
| `T3` | 多模块聚合项目（含 `<parent>`、`<properties>` 嵌套变量与 `<dependencyManagement>`） | 正确替换 `${...}` 变量、回填省略版本号，并自动将内部子模块从最终开源组件列表中剔除 |
| `T4` | L2-B `deps.dev` API 展开（使用 `httptest.Server` Mock） | 正确构造 URL 编码后的 `groupId%3AartifactId`，展开传递依赖并应用 `<exclusions>`，标记 `ResolutionSource == "DEPS_DEV"` |
| `T5` | 私有二方包（`deps.dev` 返回 404）与纯离线模式 | 不报错中断，保留直接依赖静态坐标并安全结束 |
| `T6` | 残缺版本触发 AI-1（Mock LLM 响应） | 仅对缺失版本的组件调用 AI-1，结果强制带 `ResolutionSource == "AI_INFERRED"`；`confidence < 0.5` 时自动丢弃不写入脏版本 |
