# SCAgent 前端

基于 React、TypeScript、Vite、Ant Design 与 ECharts 的企业软件成分分析工作台。

## 本地开发

```bash
npm ci
npm run dev -- --host 127.0.0.1 --port 3000
```

页面通过 Vite 将 `/api` 和 `/healthz` 代理到 `http://localhost:8080`。使用完整业务功能前，请先按照 `deploy/.env.example` 配置并启动 PostgreSQL 和 Go 后端；前端本身不提供模拟业务数据。

## 验证与构建

```bash
npm run lint
npm run typecheck
npm run build
```

构建产物位于 `dist/`。生产部署由 `deploy/nginx.conf` 提供页面路由回退及 API 反向代理。

## 浏览器验收

`browser_acceptance.mjs` 使用本机 Microsoft Edge 和运行中的真实后端，验证登录、文件上传、Git 表单、IAM、在线 OSV、AI 流式研判、人工处置、SBOM 下载与移动端导航。验收前需要先生成测试夹具、完成 HTTP 验收，并通过 `SCAGENT_ACCEPTANCE_ADMIN_PASSWORD` 提供本地测试管理员密码；测试账号仅用于本地环境，不得用于生产，也不要把真实密码写入脚本或提交到仓库。
