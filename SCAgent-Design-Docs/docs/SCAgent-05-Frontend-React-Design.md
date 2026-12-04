# SCAgent React 前端架构与页面交互设计文档

**文档编号**: `SCAGENT-DOC-05`  
**前端技术栈**: React 18.3+ / TypeScript 5.5+ / Vite 6+ / Ant Design 5.x / Tailwind CSS 3.x / TanStack Query 5.x / Zustand 5.x / ECharts 5.x  
**文档用途**: 定义前端工程架构、路由与按钮级 RBAC 控制、核心页面原型结构、SSE 实时交互与组件状态契约

---

## 1. 前端工程架构与视觉规范

### 1.1 核心依赖选型
- **UI 组件库**：`antd` (v5) + `@ant-design/icons`，统一使用 `ConfigProvider` 主题定制（安全产品推荐**冷色调深海蓝 `#1677FF` / 青灰 `#0F172A` 侧边栏 + 浅灰白内容区**）。
- **样式方案**：Tailwind CSS 负责布局与间距，Ant Design 负责表单、表格、树形控件、抽屉与弹窗。
- **服务端状态**：`@tanstack/react-query` 管理所有 GET 列表/详情缓存、分页刷新与乐观更新。
- **客户端状态**：`zustand`（配合 `persist`）仅存储 `accessToken`、`refreshToken`、`currentUser` 与 `permissions` 集合。
- **图表与可视化**：`echarts`（或 `echarts-for-react`）用于安全大盘的漏洞等级环形图、近 30 天趋势折线图与语言分布柱状图。
- **Markdown 渲染**：`react-markdown` + `remark-gfm`，用于渲染漏洞详情与 AI Agent 研判报告（禁止 `dangerouslySetInnerHTML`，防 XSS）。

### 1.2 严重等级视觉色标规范（全局统一）

| 严重等级 | 中文标签 | 色值 (Hex) | AntD Tag / Badge 风格 |
| :--- | :--- | :--- | :--- |
| `CRITICAL` | 严重 | `#CF1322` | 红色实心 / 深红底白字 |
| `HIGH` | 高危 | `#FA541C` | 橙红底 |
| `MEDIUM` | 中危 | `#FAAD14` | 琥珀黄底 |
| `LOW` | 低危 | `#1677FF` | 蓝色底 |
| `UNKNOWN` | 未知 | `#8C8C8C` | 灰色底 |

---

## 2. 路由结构与 RBAC 权限控制

### 2.1 路由菜单树

| 路径 | 页面组件 | 菜单名称 | 所需权限码 |
| :--- | :--- | :--- | :--- |
| `/login` | `LoginPage` | 登录页（无侧边栏） | 公开 |
| `/dashboard` | `DashboardPage` | 安全态势总览 | `task:read` |
| `/tasks` | `TaskListPage` | 扫描任务中心 | `task:read` |
| `/tasks/create` | `TaskCreatePage` | 新建扫描任务（支持抽屉或独立页） | `task:create` |
| `/tasks/:id` | `TaskDetailPage` | 任务扫描结果详情（含组件/漏洞/日志/AI） | `task:read` |
| `/vulns/lookup` | `OnlineLookupPage` | 漏洞在线情报查询（OSV/GHSA/Snyk） | `vuln:read` |
| `/git-configs` | `GitConfigPage` | Git 仓库凭证管理 | `git_config:read` |
| `/settings/integrations` | `IntegrationPage` | 漏洞源与 AI 模型配置 | `integration:manage` |
| `/iam/departments` | `DepartmentPage` | 部门组织架构 | `dept:manage` |
| `/iam/users` | `UserPage` | 用户管理 | `user:manage` |
| `/iam/roles` | `RolePage` | 角色与权限管理 | `role:manage` |
| `/audit-logs` | `AuditLogPage` | 系统审计日志 | `audit:read` |

### 2.2 前端权限守卫组件规范
1. **路由级守卫 (`<AuthRoute permission="task:read">`)**：未登录跳转 `/login`；无权限展示 `403` 无权访问页面。
2. **按钮级守卫 (`<Permission code="vuln:triage">`)**：无权限时隐藏操作按钮（如“删除任务”、“触发 AI 分析”、“标记误报”）。
3. **Axios 拦截器**：
   - 请求拦截器自动注入 `Authorization: Bearer <token>`。
   - 响应拦截器遇到 `40101` 时自动调用 `/auth/refresh` 静默刷新 Token 并重放原请求（使用单飞锁避免并发重复刷新）；刷新失败则清空 Zustand 状态并跳回 `/login`。

---

## 3. 核心业务页面设计

### 3.1 安全态势总览页（`/dashboard`）
- **顶部 KPI 卡片行（4 列）**：累计扫描任务数、已识别开源组件总数、待处置严重/高危漏洞数、已启用漏洞情报源状态。
- **中部图表区（2 列，14:10 比例）**：
  - 左侧：近 30 天新增漏洞趋势折线图（按严重/高危/中危堆叠）。
  - 右侧：漏洞严重等级分布环形图 + 各语言生态（Java/Python/PHP/Go/npm）组件占比条形图。
- **底部双列表**：最近 5 次扫描任务快捷入口 + Top 10 存在高危漏洞的开源组件排行。

### 3.2 扫描任务中心（`/tasks`）与创建任务流（`/tasks/create`）
- **任务列表页**：
  - 顶部筛选栏：任务名称搜索、来源类型（上传包 / Git）、状态筛选（执行中 / 已完成 / 失败）、所属部门筛选（依据数据权限显示）。
  - 表格列：任务编号与名称、扫描来源（显示文件名或 Git 仓库+分支）、命中的语言图标组、任务状态与实时进度条、漏洞统计（红/橙/黄/蓝四色紧凑胶囊数字）、创建人/部门、创建时间、操作（查看结果 / 重新扫描 / 取消 / 删除）。
- **创建任务表单（双 Tab 切换，核心流程）**：
  - **Tab 1：上传扫描包**
    - 拖拽上传组件（AntD `Upload.Dragger`），限制 `.zip` / `.tar.gz` / `.tgz`，前端校验 ≤ 200MB 并展示上传进度条。
  - **Tab 2：Git 仓库扫描**
    - 仓库 URL 输入框、分支名称（默认 `main`）。
    - Git 认证配置下拉框（从 `/git-configs` 加载，支持下拉底部“+ 新建 Git 凭证”快捷弹窗），并提供**“测试连接并拉取分支”**按钮调用 `POST /git-configs/test`。
  - **公共扫描配置区**：
    - 扫描语言勾选框组：Java、Python、PHP、Go、Node.js (npm)（默认全选）。
    - 漏洞情报源勾选：OSV.dev（默认选中）、GitHub Advisory (GHSA)、Snyk（未在系统配置中启用的源置灰并附跳转配置提示）。
    - AI Agent 开关：`开启高危漏洞 AI 自动研判`（Switch）。
  - **提交动作**：支持“保存并立即开始扫描”（默认）或“仅保存任务”，点击后自动跳转到 `/tasks/:id` 并建立 SSE 连接。

### 3.3 任务结果详情页（`/tasks/:id`，核心工作台）
页面顶部为**任务概览条**（任务名、来源、Commit SHA / 包 SHA256、耗时、**导出 CycloneDX SBOM** 按钮、**生成 AI 全局总结** 按钮、重新扫描按钮），若任务处于执行中，顶部自动展开**实时进度条与可折叠终端日志窗口**（由自定义 `useTaskSSE(taskId)` Hook 驱动）。

主体采用 4 个 Tab 页签：
1. **Tab 1：漏洞风险列表（默认激活）**
   - 筛选栏：严重等级多选、处置状态（待处理/已确认/误报/接受风险/已修复）、情报来源（OSV/GHSA/Snyk）、语言生态、CVE/组件名搜索。
   - 表格列：漏洞编号（CVE / GHSA，可复制）、严重等级与 CVSS 分数、受影响组件与当前版本、推荐修复版本（高亮绿色）、来源标签、AI 研判结论徽章（可达/可能可达/低概率/未分析）、处置状态、操作（详情 & AI 研判）。
   - **右侧详情抽屉（Drawer，宽度 720px）**：
     - 漏洞基本信息（标题、CVSS 向量、受影响版本范围、官方参考外链）。
     - 组件引入路径（展示 `manifest_path` 与直接/传递依赖链路）。
     - **AI Agent 智能分析面板**：若未分析则显示“启动 AI Agent 深度研判”按钮（支持 SSE 流式输出）；已分析则展示 `risk_verdict` 结论卡片、置信度、代码命中证据（文件名+行号+高亮代码块）与升级修复建议。
     - **人工处置表单**：切换 `triage_status` 并填写处置说明。
2. **Tab 2：开源组件清单与依赖树**
   - 支持**平铺列表视图**与**依赖树视图**切换（基于 `parent_purl` 构造树形结构）。
   - 展示组件名、生态、版本、标准 PURL、许可证（SPDX）、是否直接依赖、所在清单文件、关联漏洞数。
3. **Tab 3：AI 安全评估报告**
   - 展示整任务的 AI 汇总报告（高管风险摘要、Top 修复优先级清单、升级影响面评估），支持一键重新生成与复制 Markdown。
4. **Tab 4：执行日志**
   - 等宽字体深色日志面板，按时间轴展示 `INGEST` / `PARSE` / `MATCH` / `AI` 各阶段日志，支持按日志级别过滤。

### 3.4 漏洞在线情报查询页（`/vulns/lookup`）
- 提供独立工具页：用户输入或选择 `ecosystem` + `package` + `version`（自动拼装 PURL），勾选 `OSV.dev` / `GitHub Advisory (GHSA)` / `Snyk`，点击“实时查询”，并排展示各情报源返回的漏洞差异与修复版本，方便安全人员日常快速排查单个开源包。

### 3.5 用户、部门与 RBAC 管理页（`/iam/*`）
- **部门管理**：左侧为部门树（支持增删改与排序），右侧为该部门详情及直属成员列表。
- **用户管理**：左侧可联动部门树筛选，右侧为标准 CRUD 表格（支持分配主部门、多选角色、启用/禁用、重置密码）。
- **角色管理**：表格展示角色名称、数据权限范围（`ALL` / `DEPT_AND_CHILD` / `DEPT_ONLY` / `SELF_ONLY`），编辑抽屉内按模块展示权限码 Checkbox 矩阵。

---

## 4. 实时通信 Hook 规范（`useTaskSSE`）

由于浏览器原生 `EventSource` 不支持自定义 `Authorization` 请求头，前端需采用 `@microsoft/fetch-event-source`（或原生 `fetch` + `ReadableStream`）连接 `GET /api/v1/tasks/:id/events`：
- 任务状态为 `PENDING` / `QUEUED` / `CLONING` / `EXTRACTING` / `PARSING` / `MATCHING` / `AI_ANALYZING` 时自动建立连接。
- 收到 `progress` 事件时即时更新进度条并追加日志到终端窗口。
- 收到 `completed` 或 `failed` 事件时自动关闭连接，并调用 `queryClient.invalidateQueries(['task', taskId])` 刷新组件与漏洞列表。
