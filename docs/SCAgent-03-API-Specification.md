# SCAgent RESTful API 与实时事件接口规范

**文档编号**: `SCAGENT-DOC-03`  
**接口前缀**: `/api/v1`  
**认证方式**: `Authorization: Bearer <access_token>`（登录与刷新接口除外）  

---

## 1. 通用响应与分页规范

### 1.1 统一响应信封（JSON Envelope）

所有 JSON 接口（不含文件流下载与 SSE）必须返回统一结构：

```json
{
  "code": 0,
  "message": "ok",
  "request_id": "req_01j9x7k8m2n4",
  "data": {}
}
```

### 1.2 统一分页结构（`data` 内部）

```json
{
  "items": [],
  "total": 128,
  "page": 1,
  "page_size": 20
}
```

### 1.3 标准业务错误码

| HTTP 状态码 | 业务 `code` | 含义 |
| :--- | :--- | :--- |
| `200` | `0` | 成功 |
| `400` | `40001` | 参数校验失败（`data` 可携带字段错误映射） |
| `400` | `40002` | 上传文件格式不支持或超过体积限制 |
| `401` | `40101` | Token 缺失、无效或已过期 |
| `403` | `40301` | 缺少接口所需 RBAC 权限码 |
| `403` | `40302` | 越权访问（目标资源不在当前用户部门数据范围内） |
| `404` | `40401` | 资源不存在 |
| `409` | `40901` | 资源冲突（如用户名重复、任务当前状态不允许重复启动） |
| `500` | `50001` | 服务器内部错误 |
| `502` | `50201` | 外部漏洞源或 LLM API 调用失败 |

---

## 2. 认证与个人信息模块（Auth）

| Method | Endpoint | 所需权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `POST` | `/auth/login` | 公开 | 用户名/邮箱 + 密码登录，返回 `access_token`、`refresh_token` 及用户信息 |
| `POST` | `/auth/refresh` | 公开 | 使用 `refresh_token` 换取新 `access_token` |
| `POST` | `/auth/logout` | 已登录 | 登出并记录审计日志 |
| `GET` | `/auth/me` | 已登录 | 获取当前用户资料、所属部门、角色列表及扁平化的 `permissions[]` 集合 |
| `PUT` | `/auth/password` | 已登录 | 修改本人密码（需校验旧密码） |

**`GET /api/v1/auth/me` 响应示例**：
```json
{
  "code": 0,
  "message": "ok",
  "data": {
    "id": 12,
    "username": "zhangsan",
    "display_name": "张三",
    "email": "zhangsan@example.com",
    "department": { "id": 3, "name": "基础架构部", "code": "INFRA" },
    "roles": [{ "id": 3, "code": "developer", "name": "研发工程师", "data_scope": "DEPT_ONLY" }],
    "permissions": ["task:read", "task:create", "task:execute", "vuln:read", "vuln:triage", "sbom:export", "ai:analyze"]
  }
}
```

---

## 3. 用户、部门与 RBAC 管理模块（IAM）

| Method | Endpoint | 所需权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/departments/tree` | 已登录 | 获取完整部门树（用于前端选择器与组织架构页） |
| `POST` | `/departments` | `dept:manage` | 新建部门（自动计算 `ancestors`） |
| `PUT` | `/departments/:id` | `dept:manage` | 修改部门名称、排序、状态或调整父级（同步更新子节点 `ancestors`） |
| `DELETE` | `/departments/:id` | `dept:manage` | 删除部门（存在子部门或关联用户时拒绝并返回 `40901`） |
| `GET` | `/users` | `user:manage` | 分页查询用户（支持 `dept_id`、`keyword`、`status` 筛选） |
| `POST` | `/users` | `user:manage` | 创建用户并分配 `dept_id` 与 `role_ids[]` |
| `PUT` | `/users/:id` | `user:manage` | 更新用户信息、部门、角色或启用/禁用状态 |
| `POST` | `/users/:id/reset-password` | `user:manage` | 管理员重置指定用户密码 |
| `GET` | `/roles` | `role:manage` | 获取角色列表及各角色绑定的 `permission_codes[]` |
| `POST` | `/roles` | `role:manage` | 新建角色（设置 `data_scope` 与 `permission_ids[]`） |
| `PUT` | `/roles/:id` | `role:manage` | 更新角色权限集与数据范围（禁止修改 `super_admin` 核心权限） |
| `GET` | `/permissions` | `role:manage` | 获取系统全部权限码列表（按 `module` 分组） |

---

## 4. Git 仓库认证配置模块（Git Config）

| Method | Endpoint | 所需权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/git-configs` | `git_config:read` | 获取当前部门数据范围内的 Git 凭证列表（敏感字段仅返回 `has_secret: true`） |
| `POST` | `/git-configs` | `git_config:write` | 新建 Git 凭证（支持 `HTTP_TOKEN`、`HTTP_BASIC`、`SSH_KEY`） |
| `PUT` | `/git-configs/:id` | `git_config:write` | 更新凭证（`secret` 为空时保持原加密值不变） |
| `DELETE` | `/git-configs/:id` | `git_config:write` | 删除凭证 |
| `POST` | `/git-configs/test` | `git_config:write` | 测试连接（执行 `git ls-remote --heads <git_url>`，验证凭证是否有效并返回分支列表） |

---

## 5. 扫描任务与执行控制模块（Scan Tasks）

### 5.1 接口清单

| Method | Endpoint | 所需权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/tasks` | `task:read` | 分页查询扫描任务（受部门数据权限过滤；支持 `status`、`source_type`、`keyword`） |
| `POST` | `/tasks/upload` | `task:create` | `multipart/form-data` 创建上传包扫描任务（含文件流与 JSON 配置参数） |
| `POST` | `/tasks/git` | `task:create` | `application/json` 创建 Git 仓库扫描任务 |
| `POST` | `/tasks/:id/start` | `task:execute` | 启动或重新扫描指定任务（推入 Worker 队列） |
| `POST` | `/tasks/:id/cancel` | `task:execute` | 取消排队中或执行中的任务（触发 `context.CancelFunc`） |
| `GET` | `/tasks/:id` | `task:read` | 获取任务详情、各等级漏洞统计、各语言组件分布 |
| `DELETE` | `/tasks/:id` | `task:delete` | 删除任务及关联组件、漏洞命中记录 |
| `GET` | `/tasks/:id/logs` | `task:read` | 获取任务历史执行日志 |
| `GET` | `/tasks/:id/events` | `task:read` | **SSE 实时事件流**，推送任务状态变更、进度百分比与实时扫描日志 |
| `GET` | `/tasks/:id/sbom` | `sbom:export` | 下载该任务的 [CycloneDX](https://cyclonedx.org/specification/overview/) 1.7 JSON 格式 SBOM 文件 |

### 5.2 关键请求体示例

**`POST /api/v1/tasks/git`**：
```json
{
  "name": "订单核心服务-主干扫描",
  "git_url": "https://gitlab.internal.com/commerce/order-service.git",
  "git_branch": "main",
  "git_config_id": 5,
  "ecosystems": ["java", "npm"],
  "vuln_providers": ["osv", "ghsa"],
  "enable_ai_triage": true,
  "auto_start": true
}
```

**`POST /api/v1/tasks/upload` (`multipart/form-data`)**：
- `file`: 二进制压缩包（`.zip` / `.tar.gz` / `.tgz`）
- `name`: 任务名称
- `ecosystems`: JSON 数组字符串，如 `["python","go"]`
- `vuln_providers`: JSON 数组字符串，如 `["osv","snyk"]`
- `enable_ai_triage`: `"true"` / `"false"`
- `auto_start`: `"true"` / `"false"`

**`GET /api/v1/tasks/:id/events` (SSE 消息格式)**：
```text
event: progress
data: {"status":"PARSING","progress":45,"stage":"PARSE","message":"已解析 pom.xml，发现 68 个 Java 组件"}

event: progress
data: {"status":"MATCHING","progress":75,"stage":"MATCH","message":"OSV.dev 批量匹配完成，检出 12 个漏洞"}

event: completed
data: {"status":"COMPLETED","progress":100,"vuln_total":12,"vuln_critical":2}
```

---

## 6. 组件、漏洞风险与 AI Agent 分析模块

### 6.1 组件与漏洞查询接口

| Method | Endpoint | 所需权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/tasks/:id/components` | `vuln:read` | 分页/树形查询任务检出的开源组件（支持 `ecosystem`、`is_direct`、`has_vuln`、`keyword`） |
| `GET` | `/tasks/:id/vulnerabilities` | `vuln:read` | 分页查询任务命中的漏洞风险（支持 `severity`、`triage_status`、`provider`、`ecosystem`、`keyword`） |
| `GET` | `/vulnerabilities/:task_vuln_id` | `vuln:read` | 获取单条命中漏洞的完整详情（含受影响范围、修复版本、CVSS 向量、引用链接、组件路径、最新 AI 研判结果） |
| `PATCH` | `/vulnerabilities/:task_vuln_id/triage` | `vuln:triage` | 更新漏洞人工处置状态（`CONFIRMED` / `FALSE_POSITIVE` / `ACCEPTED_RISK` / `FIXED`）与备注 |
| `POST` | `/vulnerabilities/online-lookup` | `vuln:read` | 按 PURL（如 `pkg:npm/lodash@4.17.20`）实时在线查询已启用的 OSV / GHSA / Snyk 情报源并对比返回 |

### 6.2 AI Agent 研判接口

| Method | Endpoint | 所需权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `POST` | `/tasks/:id/ai-summary` | `ai:analyze` | 触发 AI Agent 生成整个扫描任务的高管摘要与修复优先级路线图 |
| `POST` | `/vulnerabilities/:task_vuln_id/ai-analyze` | `ai:analyze` | 触发 AI Agent 对单条漏洞进行深度研判（支持 `?stream=true` 返回 SSE 流式思考与结论） |
| `GET` | `/tasks/:id/ai-analyses` | `vuln:read` | 获取该任务下所有已生成的 AI 研判记录 |

---

## 7. 仪表盘与系统集成配置模块

| Method | Endpoint | 所需权限 | 说明 |
| :--- | :--- | :--- | :--- |
| `GET` | `/dashboard/overview` | `task:read` | 获取当前数据范围内的总览统计（任务总数、组件总数、按严重等级分布、近 30 天趋势、Top 10 高危组件、各语言分布） |
| `GET` | `/integrations` | `integration:manage` | 获取 OSV / GHSA / Snyk / LLM 配置列表（密钥掩码） |
| `PUT` | `/integrations/:provider_key` | `integration:manage` | 更新指定情报源或 LLM 的启用状态、Endpoint 与加密 Token |
| `POST` | `/integrations/:provider_key/test` | `integration:manage` | 连通性测试（例如用已知测试组件请求 OSV/GHSA/Snyk，或向 LLM 发最小探针请求） |
| `GET` | `/audit-logs` | `audit:read` | 分页查询系统操作审计日志 |
