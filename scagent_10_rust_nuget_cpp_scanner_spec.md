# SCAgent Rust / .NET (NuGet) / C & C++ 多语言扫描引擎详细开发规范

**文档编号**: `SCAGENT-DOC-10`
**适用模块**: `backend/internal/scanner/parser/{rust,nuget,cpp}`、`backend/internal/scanner/matcher`、`backend/internal/agent`
**实现语言**: Go 1.23+（零外部构建工具强依赖，复用 `BurntSushi/toml`、`encoding/xml`、`encoding/json`）
**文档用途**: 面向下游 AI 编程 Agent 的三大高优先级生态扩展开发规范，涵盖文件解析规则、传递依赖还原、多源漏洞生态映射、前端/数据库联动配置及完整单元测试验收清单

---

## 1. 全局生态注册与多源漏洞映射规范（必改前置项）

在实现 3 个新解析器前，必须先统一以下跨模块映射表，**严禁写错大小写**（OSV.dev、GitHub Advisory、Snyk 与 deps.dev 对生态名称大小写敏感）：

| 内部 `ecosystem` 标识 | 标准 PURL 前缀 | OSV.dev `ecosystem` | GitHub GHSA `ecosystem` | Snyk PURL Type | deps.dev `system` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `cargo` | `pkg:cargo/<name>@<version>` | `crates.io`（参考 [OSV Schema](https://ossf.github.io/osv-schema/)） | `rust`（参考 [GitHub Advisories](https://docs.github.com/en/rest/security-advisories/global-advisories)） | `cargo`（参考 [Snyk API](https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/issues-list-issues-for-a-package)） | `cargo`（参考 [deps.dev API](https://docs.deps.dev/api/v3/)） |
| `nuget` | `pkg:nuget/<name>@<version>` | `NuGet` | `nuget` | `nuget` | `nuget` |
| `conan` | `pkg:conan/<name>@<version>` | 按 Commit / `OSS-Fuzz` 兜底 | 不直接支持（降级） | `conan` | 暂不支持（走本地锁/静态） |
| `generic`（vcpkg / CMake） | `pkg:generic/<name>@<version>` | `OSS-Fuzz` / `GIT` Commit | 不直接支持（降级） | `generic` | 暂不支持 |

### 1.1 需要同步更新的公共位置
1. **后端任务校验**：在 `handler/task_create.go` 与 `scan_tasks.ecosystems` 默认值中新增 `"rust"`、`"nuget"`、`"cpp"`（分别映射到内部解析器 `cargo`、`nuget`、`conan`/`generic`）。
2. **漏洞匹配器 (`internal/scanner/matcher/`)**：
   - `osv.go`：支持 `pkg:cargo/`、`pkg:nuget/` 直接查 `/v1/querybatch`；针对 C/C++ 若组件带有 `git_commit`（如 CMake `FetchContent` 的 Commit SHA），优先使用 OSV `{"commit": "<sha>"}` 查询，否则对知名开源 C/C++ 库（如 `openssl`、`zlib`、`curl`、`libxml2`、`sqlite`、`ffmpeg`）映射至 `OSS-Fuzz` 名称查询。
   - `ghsa.go`：补全 `cargo -> rust`、`nuget -> nuget` 的参数映射；对 `conan`/`generic` 跳过 GHSA 请求避免 422 报错。
   - `snyk.go`：直接透传 URL 编码后的 `pkg:cargo/...`、`pkg:nuget/...`、`pkg:conan/...`、`pkg:generic/...`（Snyk 官方已原生支持这 4 种 PURL 类型）。
3. **前端生态选项**：在 `TaskCreatePage.tsx`、`OnlineLookupPage.tsx`、`TaskDetailPage.tsx` 与 `DashboardPage.tsx` 中追加 Rust、.NET (NuGet)、C/C++ 徽章与筛选选项。

---

## 2. Rust (Cargo) 扫描器规范（`internal/scanner/parser/rust/`）

### 2.1 目录与解析优先级
```text
backend/internal/scanner/parser/rust/
├── scanner.go          # L1 (Cargo.lock) -> L2 (Cargo.toml + deps.dev) -> AI-1
├── lock_parser.go      # Cargo.lock v1/v2/v3/v4 TOML 解析器
├── toml_parser.go      # Cargo.toml + Workspace 继承解析器
└── scanner_test.go
```
扫描时跳过 `target/`、`.git/` 目录。同一项目目录同时存在 `Cargo.lock` 与 `Cargo.toml` 时，**以 `Cargo.lock` 为准**，同时读取 `Cargo.toml` 标记 `IsDirect = true` 与 `Scope`。

### 2.2 L1：`Cargo.lock` 精确解析（`lock_parser.go`）
使用现有依赖 `github.com/BurntSushi/toml` 反序列化 `[[package]]` 数组：
1. **识别并剔除本地 Workspace Crate**：`Cargo.lock` 中**没有 `source` 字段**（或 `source == ""`）的 `[[package]]` 属于本仓库内部 Crate。**必须将其加入 `InternalCrates` 集合，不作为外部开源组件上报**，但需保留其 `dependencies[]` 列表以确定哪些外部 Crate 是直接依赖（`Depth = 1`）。
2. **解析 `dependencies[]` 依赖边**：
   - `Cargo.lock` 中依赖项格式可能为 `"serde"`（唯一版本）、`"syn 2.0.79"` 或 `"syn 2.0.79 (registry+https://github.com/rust-lang/crates.io-index)"`。
   - 统一拆分出 `name` 与可选 `version`，据此构建 `ParentPURL` 与 `Depth`。
3. **标记来源**：`ResolutionSource = "LOCKFILE"`，`Confidence = 1.0`。

### 2.3 L2：`Cargo.toml` 静态解析 + `deps.dev` 展开（`toml_parser.go`）
Rust 库项目（Library Crate）通常不提交 `Cargo.lock`，此时自动进入 L2：
1. 读取根 `Cargo.toml` 的 `[workspace.dependencies]`，构建 Workspace 统一版本映射表。
2. 解析各模块 `Cargo.toml` 的 `[dependencies]`（`scope = "prod"`）、`[dev-dependencies]`（`scope = "dev"`）、`[build-dependencies]`（`scope = "build"`）：
   - 支持简写字符串：`serde = "1.0.210"`
   - 支持内联表：`tokio = { version = "1.40", features = ["full"] }`
   - 支持重命名包：`my_log = { package = "log", version = "0.4.22" }`（**组件名必须取 `package` 字段而非 Key**）
   - 支持 Workspace 继承：`serde = { workspace = true }`（从根 `[workspace.dependencies]` 回填版本）
   - 跳过含 `path = "..."` 的本地 Crate。
3. 将确定版本的直接依赖并发调用 [deps.dev `GetDependencies`](https://docs.deps.dev/api/v3/)（`GET /v3/systems/cargo/packages/{name}/versions/{version}:dependencies`）展开传递依赖树，标记 `ResolutionSource = "DEPS_DEV"`。

### 2.4 Rust 专属 AI Agent 增强规则
- **AI-1（残缺补全）**：仅对 `git = "https://..."` 无锁定 tag/rev 或版本缺失的项触发。
- **AI-2（可达性检索注意要点）**：在 `src/**/*.rs` 检索代码调用时，**必须将包名中的连字符 `-` 替换为下划线 `_`**（例如 Crate 名 `serde-json` 在 Rust 源码中为 `use serde_json::...`），同时支持检查 `Cargo.toml` 中是否启用了触发漏洞的特定 `features`！

---

## 3. .NET / C# (NuGet) 扫描器规范（`internal/scanner/parser/nuget/`）

### 3.1 目录与解析优先级
```text
backend/internal/scanner/parser/nuget/
├── scanner.go          # L1 (packages.lock.json) -> L2 (*.csproj + CPM + packages.config + deps.dev) -> AI-1
├── lock_parser.go      # packages.lock.json & packages.<proj>.lock.json 解析器
├── csproj_parser.go    # *.csproj / *.fsproj / Directory.Packages.props / Directory.Build.props XML 解析器
├── legacy_parser.go    # 旧版 .NET Framework packages.config 解析器
└── scanner_test.go
```
扫描时跳过 `bin/`、`obj/`、`packages/`、`.git/` 目录。

### 3.2 L1：`packages.lock.json` 精确解析（`lock_parser.go`）
参考 [Microsoft NuGet PackageReference 锁文件文档](https://learn.microsoft.com/en-us/nuget/consume-packages/package-references-in-project-files)，同时匹配 `packages.lock.json` 与多项目同目录时的 `packages.*.lock.json`：
1. JSON 顶层 `dependencies` 按 Target Framework（如 `net8.0`、`netstandard2.0`）分组。
2. 遍历每个 Framework 下的包映射：
   - `type == "Project"`：属于本 Solution 内部项目引用，**剔除不作为外部开源包**，但保留其子节点穿透。
   - `type == "Direct"`：`IsDirect = true, Depth = 1`。
   - `type == "Transitive"`：`IsDirect = false, Depth >= 2`。
   - **版本号必须取 `resolved` 字段**（而非 `requested` 范围），并依据各节点的 `dependencies` 子映射还原 `ParentPURL`。
3. 同一包在多目标框架下出现相同版本时去重合并（保留 `IsDirect = true` 优先）。

### 3.3 L2：`*.csproj` + Central Package Management (CPM) + `packages.config`（`csproj_parser.go`）
无锁文件时，遵循 [Microsoft Central Package Management 规范](https://learn.microsoft.com/en-us/nuget/consume-packages/central-package-management)：
1. **向上查找共享配置**：从每个 `*.csproj`（同时兼容 `*.fsproj`、`*.vbproj`）所在目录逐级向上至仓库根目录，合并 `Directory.Build.props` 中的 `<PropertyGroup>` 自定义 MSBuild 变量（如 `$(NewtonsoftVersion)`）与 `Directory.Packages.props` 中的 `<PackageVersion Include="..." Version="..." />` 中心版本表。
2. **解析 `<PackageReference>`**：
   - 提取 `Include`（或 `Update`）作为包名；版本号按优先级取：`VersionOverride` > `Version` 属性 > `<Version>` 子元素 > `Directory.Packages.props` 中心表；执行 `$(PropName)` 变量替换。
   - 若包含 `PrivateAssets="all"`（如构建期代码分析器 `StyleCop.Analyzers`），标记 `Scope = "dev"` 便于降噪。
3. **兼容旧版 `packages.config`**：解析 `<packages><package id="..." version="..." developmentDependency="true|false" /></packages>`。
4. **传递依赖展开**：将确定版本的 NuGet 包并发调用 [deps.dev `GetDependencies`](https://docs.deps.dev/api/v3/)（`GET /v3/systems/nuget/packages/{name}/versions/{version}:dependencies`），标记 `ResolutionSource = "DEPS_DEV"`。

### 3.4 .NET 专属 AI Agent 增强规则
- **AI-1**：仅对含复杂 MSBuild `Condition="..."` 表达式或未解析 `$(Var)` 的残缺版本触发。
- **AI-2**：在 `**/*.cs`（排除 `*Tests/`、`*.Tests/` 目录）检索 `using <Namespace>;` 与 `Program.cs` / `Startup.cs` / `appsettings*.json` 中的中间件注册代码，结合 `Scope = "dev"`（如 `PrivateAssets="all"`）做可达性降噪。

---

## 4. C / C++ (Conan / vcpkg / CMake) 扫描器规范（`internal/scanner/parser/cpp/`）

C/C++ 生态碎片化最严重，扫描器必须按**“锁文件 > 包管理器清单 > 构建脚本启发式提取 > AI 上下文补全”**四层协同工作。

### 4.1 目录结构
```text
backend/internal/scanner/parser/cpp/
├── scanner.go          # 聚合 Conan / vcpkg / CMake 解析结果与去重
├── conan_parser.go     # conan.lock (v1 & v2) / conanfile.txt / conanfile.py
├── vcpkg_parser.go     # vcpkg.json (dependencies / overrides / baseline)
├── cmake_parser.go     # CMakeLists.txt (find_package / FetchContent / ExternalProject)
└── scanner_test.go
```
扫描时跳过 `build/`、`cmake-build-*`、`out/`、`vcpkg_installed/`、`.git/` 目录。

### 4.2 Conan 解析规范（`conan_parser.go`）
参考 [Conan 2 Lockfiles 官方文档](https://docs.conan.io/2/tutorial/versioning/lockfiles.html)：
1. **L1 · `conan.lock`（优先）**：
   - **Conan 2.x 格式（`version: "0.5"`）**：解析 `requires[]`（`scope = "prod"`）与 `build_requires[]`（`scope = "build"`），条目格式如 `"zlib/1.3.1#905c3f0...%1675278126"`；按 `/` 拆出 `name` 与 `version`，剥离 `#revision`、`%timestamp` 和 `@user/channel`。生成 `pkg:conan/<name>@<version>`。
   - **Conan 1.x 格式（`graph_lock.nodes`）**：遍历节点 Map，解析 `ref` 字段与 `requires[]` 节点 ID 数组，完整还原 `ParentPURL` 与 `Depth`。
2. **L2 · `conanfile.txt` & `conanfile.py`**：
   - `conanfile.txt`：按 INI 分段解析 `[requires]`（`prod`）与 `[tool_requires]`/`[build_requires]`（`build`），提取 `<name>/<version>`。
   - `conanfile.py`：使用正则安全提取（**严禁执行 Python 代码**）`requires = (...)` 列表与 `self.requires("pkg/ver")`、`self.tool_requires("pkg/ver")` 调用。

### 4.3 vcpkg 解析规范（`vcpkg_parser.go`）
解析 `vcpkg.json`：
1. 读取 `overrides[]` 数组（含精确锁定 `name` + `version` / `version-string` / `version-semver`，最高优先级）。
2. 读取 `dependencies[]` 数组：兼容纯字符串（`"zlib"`）与对象（`{"name": "openssl", "version>=": "3.1.0"}`）。
3. 若依赖未写版本但存在 `overrides`，从 `overrides` 回填；若仍无版本且存在 `builtin-baseline`，记录 `UnresolvedReason = "vcpkg_baseline_only"` 供 AI-1 或后续版本基线查询处理。生成 `pkg:generic/<name>@<version>`。

### 4.4 CMake 解析规范（`cmake_parser.go`）
静态扫描 `CMakeLists.txt` 与 `cmake/*.cmake`：
1. **提取 `set(VAR value)` 常量表**，用于替换 `${VAR}` 版本变量。
2. **三类核心指令提取**：
   - `FetchContent_Declare(<Name> GIT_REPOSITORY <url> GIT_TAG <tag_or_sha>)`：若 `GIT_TAG` 为 40 位十六进制 SHA，同时保存 `git_commit` 供 OSV.dev 精确查洞；若为 `v1.2.3` 则剥离前导 `v` 作为版本。
   - `ExternalProject_Add(<Name> URL <tarball_url> ...)`：从 URL 文件名中正则提取版本号（如 `openssl-3.0.8.tar.gz` → `3.0.8`）。
   - `find_package(<Name> [version] ...)`：提取库名与可选最低版本；若无版本号（如 `find_package(OpenSSL REQUIRED)`），保留组件并标记 `UnresolvedReason = "cmake_no_version"`。

### 4.5 C/C++ 专属 AI Agent 增强规则
- **AI-1（C/C++ 核心亮点）**：针对 `CMakeLists.txt` 无版本 `find_package`、`vcpkg.json` 仅靠 `builtin-baseline` 或 `conanfile.py` 复杂条件分支导致的残缺版本，AI 读取仓库中的 `Dockerfile`（如 `apt-get install libssl-dev`）、`README.md` 或 `third_party/` 头文件版本宏（如 `#define ZLIB_VERSION "1.2.11"`）反推精确版本，强制标记 `ResolutionSource = "AI_INFERRED"`。
- **AI-2（可达性研判）**：在 `**/*.{c,cc,cpp,cxx,h,hpp}` 中检索 `#include <...>` 及受影响 C/C++ 函数调用点（如 `SSL_CTX_new`、`xmlReadMemory`、`curl_easy_setopt`），过滤未实际编译链接的死代码或测试代码。

---

## 5. 下游 AI Agent 验收测试清单（Definition of Done）

实现完成后，3 个新解析器必须分别通过 `go test -v ./internal/scanner/parser/{rust,nuget,cpp}/...` 及 `matcher` 联动测试，覆盖以下 9 组核心用例：

| 用例编号 | 所属生态 | 测试 Fixture 场景 | 预期断言 |
| :--- | :--- | :--- | :--- |
| `R1` | Rust | 多 Workspace `Cargo.lock`（含本地无 `source` Crate + 外部带版本号依赖边） | 剔除本地 Crate，准确还原外部 `IsDirect`、`ParentPURL` 与 `pkg:cargo/` |
| `R2` | Rust | 无锁文件 `Cargo.toml`（含 `[workspace.dependencies]`、`package = "log"` 重命名 + Mock `deps.dev`） | 正确解析重命名后的真实包名并展开传递依赖（`DEPS_DEV`） |
| `R3` | Rust | AI-2 检索 `serde-json` 源码调用 | 自动将 `-` 转为 `_` 命中 `use serde_json::...` |
| `N1` | .NET | `packages.lock.json`（含 `Project`/`Direct`/`Transitive` 与多目标框架） | 剔除 `Project` 内部引用，取 `resolved` 版本，生成 `pkg:nuget/` |
| `N2` | .NET | `*.csproj` + 上级 `Directory.Packages.props` + `$(Var)` 属性替换 | 准确回填中心管理版本号，`PrivateAssets="all"` 标记 `scope="dev"` |
| `N3` | .NET | 旧版 `packages.config` + Mock `deps.dev` | 准确解析包名版本并展开传递依赖 |
| `C1` | C/C++ | `conan.lock`（Conan 2.x `version: "0.5"` 与 Conan 1.x `graph_lock` 各 1 份） | 正确剥离 `#rev%ts` 生成 `pkg:conan/<name>@<version>` |
| `C2` | C/C++ | `vcpkg.json`（含 `overrides`）+ `CMakeLists.txt`（含 `FetchContent_Declare` `GIT_TAG`） | 优先应用 `overrides` 版本；提取 `FetchContent` 的版本与 Commit SHA |
| `C3` | 联动 | `matcher` 生态映射单测（OSV + GHSA + Snyk Mock） | 验证 `cargo -> crates.io / rust`、`nuget -> NuGet / nuget`、`conan` 跳过 GHSA 且正常请求 Snyk |
