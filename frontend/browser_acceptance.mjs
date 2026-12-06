import { chromium, expect } from '@playwright/test'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const runtime = path.join(root, '.runtime')
const screenshots = path.join(runtime, 'screenshots')
mkdirSync(screenshots, { recursive: true })
const base = process.env.SCAGENT_ACCEPTANCE_BASE || 'http://127.0.0.1:7100'
const edge = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'
if (!existsSync(edge)) throw new Error('Local Microsoft Edge is required for this acceptance run')
const browser = await chromium.launch({ executablePath: edge, headless: true, args: ['--disable-dev-shm-usage'] })
const report = []
const errors = []
const expectedResponses = [
  ['/api/v1/auth/login', 401],
  ['/api/v1/vulnerabilities/online-lookup', 400],
]

function observe(page) {
  page.on('pageerror', (error) => errors.push({ type: 'pageerror', message: error.message }))
  page.on('requestfailed', (request) => {
    if (!request.failure()?.errorText.includes('ERR_ABORTED')) errors.push({ type: 'requestfailed', url: request.url(), message: request.failure()?.errorText })
  })
  page.on('response', (response) => {
    if (response.status() < 400) return
    if (!expectedResponses.some(([suffix, status]) => response.url().includes(suffix) && response.status() === status)) errors.push({ type: 'http', status: response.status(), url: response.url() })
  })
  page.on('console', (message) => {
    if (message.type() !== 'error') return
    const location = message.location().url
    if (expectedResponses.some(([suffix, status]) => location.includes(suffix) && message.text().includes(String(status)))) return
    errors.push({ type: 'console', message: message.text(), location })
  })
}

async function pass(name, detail) {
  report.push({ check: name, passed: true, detail })
  console.log('PASS', name, detail ? JSON.stringify(detail) : '')
}

async function screenshot(page, name) {
  await page.screenshot({ path: path.join(screenshots, name + '.png'), fullPage: true, animations: 'disabled' })
}

async function noOverflow(page, label) {
  const dimensions = await page.evaluate(() => ({ viewport: innerWidth, document: document.documentElement.scrollWidth, body: document.body.scrollWidth }))
  if (Math.max(dimensions.document, dimensions.body) > dimensions.viewport + 1) throw new Error(`${label} horizontal overflow: ${JSON.stringify(dimensions)}`)
}

async function login(page, username = 'admin', password = process.env.SCAGENT_ACCEPTANCE_ADMIN_PASSWORD) {
  if (!password) throw new Error('Set SCAGENT_ACCEPTANCE_ADMIN_PASSWORD for the local acceptance account')
  await page.goto(base + '/login')
  await page.getByLabel('账号或邮箱').fill(username)
  await page.getByLabel('密码', { exact: true }).fill(password)
  await page.getByRole('button', { name: '安全登录' }).click()
  await expect(page).toHaveURL(/\/dashboard$/)
  await expect(page.getByRole('heading', { name: '安全态势总览', exact: true }).last()).toBeVisible()
}

async function logout(page) {
  await page.getByRole('button', { name: '账号设置' }).click()
  await page.getByRole('menuitem', { name: '退出登录' }).click()
  await page.getByRole('button', { name: '退出登录', exact: true }).last().click()
  await expect(page).toHaveURL(/\/login$/)
}

async function main() {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 1 })
  observe(page)
  await page.goto(base + '/login')
  await page.getByRole('button', { name: '安全登录' }).click()
  await expect(page.getByText('请输入账号或邮箱')).toBeVisible()
  await expect(page.getByText('请输入密码', { exact: true })).toBeVisible()
  await screenshot(page, '01-login-1440')
  await noOverflow(page, 'desktop login')
  await page.getByLabel('账号或邮箱').fill('admin')
  await page.getByLabel('密码', { exact: true }).fill('incorrect-test-password')
  await page.getByRole('button', { name: '安全登录' }).click()
  await expect(page.getByText(/账号或密码错误/)).toBeVisible()
  await login(page)
  await expect(page.locator('canvas').first()).toBeVisible()
  await page.waitForTimeout(800)
  await screenshot(page, '02-dashboard-1440')
  await noOverflow(page, 'desktop dashboard')
  await pass('登录校验、错误提示、管理员登录与看板图表')

  const routes = [
    ['/tasks', '扫描任务中心'], ['/tasks/create', '新建扫描任务'], ['/vulns/lookup', '在线漏洞情报查询'],
    ['/git-configs', '凭证与外部情报源'], ['/settings/integrations', '凭证与外部情报源'],
    ['/iam/departments', '组织架构与权限中心'], ['/iam/users', '组织架构与权限中心'], ['/iam/roles', '组织架构与权限中心'], ['/audit-logs', '组织架构与权限中心'],
  ]
  for (const [route, title] of routes) {
    await page.goto(base + route)
    await expect(page.getByRole('heading', { name: title, exact: true }).last()).toBeVisible()
    await expect(page.locator('.ant-spin-spinning')).toHaveCount(0, { timeout: 30000 })
    await page.waitForTimeout(200)
    await noOverflow(page, route)
    await screenshot(page, 'route-' + route.replaceAll('/', '-').slice(1))
  }
  await pass('全部原型路由直接访问与 1440 布局')

  await page.goto(base + '/tasks/create')
  await page.getByRole('button', { name: '仅保存任务' }).click()
  await expect(page.locator('.ant-message').getByText('请选择一个源码压缩包', { exact: true }).last()).toBeVisible()
  await page.getByLabel('任务名称（可选）').fill('浏览器上传保存验收')
  await page.locator('input[type=file]').setInputFiles(path.join(runtime, 'five-language-fixture.zip'))
  await expect(page.getByText('five-language-fixture.zip', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'delete', exact: true }).click()
  await expect(page.getByText('five-language-fixture.zip', { exact: true })).toBeHidden()
  await page.getByRole('button', { name: '仅保存任务' }).click()
  await expect(page.locator('.ant-message').getByText('请选择一个源码压缩包', { exact: true }).last()).toBeVisible()
  await page.locator('input[type=file]').setInputFiles(path.join(runtime, 'five-language-fixture.zip'))
  await expect(page.getByText('five-language-fixture.zip', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: '仅保存任务' }).click()
  await expect(page).toHaveURL(/\/tasks\/\d+$/, { timeout: 15000 })
  const pendingId = Number(page.url().split('/').pop())
  await expect(page.getByText('等待扫描')).toBeVisible()
  await screenshot(page, '03-upload-pending-task')
  const deleted = await page.evaluate(async (id) => {
    const token = JSON.parse(localStorage.getItem('scagent-session')).state.accessToken
    const response = await fetch('/api/v1/tasks/' + id, { method: 'DELETE', headers: { Authorization: 'Bearer ' + token } })
    return response.json()
  }, pendingId)
  if (deleted.code !== 0) throw new Error('Pending browser task cleanup failed: ' + JSON.stringify(deleted))
  await pass('真实文件选择、任务保存、待扫描详情与清理', { pendingId })

  await page.goto(base + '/tasks/create')
  await page.getByRole('tab', { name: 'Git 仓库扫描' }).click()
  await page.getByLabel('仓库地址').fill('not-a-valid-repository')
  await page.getByRole('button', { name: '测试连接并拉取分支' }).click()
  await expect(page.getByText('仅支持 HTTP(S)、SSH Git 地址')).toBeVisible()
  await page.getByLabel('仓库地址').fill('https://github.com/octocat/Hello-World.git')
  await page.locator('#git_config_id').click()
  await page.getByRole('button', { name: '新建 Git 凭证' }).click()
  const gitDialog = page.getByRole('dialog', { name: '新建 Git 凭证' })
  await expect(gitDialog).toBeVisible()
  await expect(gitDialog.getByLabel('凭证名称')).toBeFocused()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog', { name: '新建 Git 凭证' })).toBeHidden()
  await pass('Git 表单校验与凭证弹窗 Esc 关闭')

  await page.goto(base + '/iam/departments')
  await page.getByRole('button', { name: /新建/ }).click()
  const departmentDialog = page.getByRole('dialog', { name: '新建子部门' })
  await expect(departmentDialog).toBeVisible()
  await expect.poll(() => departmentDialog.evaluate((element) => element.contains(document.activeElement))).toBe(true)
  await departmentDialog.getByRole('button', { name: /^保\s*存$/ }).click()
  await expect(departmentDialog.getByText('请输入', { exact: false }).first()).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(departmentDialog).toBeHidden()
  await page.goto(base + '/iam/users')
  await page.getByRole('button', { name: '新建用户' }).click()
  await page.getByRole('button', { name: '保存用户' }).click()
  await expect(page.getByText('请输入', { exact: false }).first()).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog', { name: '新建用户' })).toBeHidden()
  await page.goto(base + '/iam/roles')
  await page.getByRole('button', { name: '新建角色' }).click()
  await expect(page.getByRole('dialog', { name: '新建角色' })).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog', { name: '新建角色' })).toBeHidden()
  await pass('部门、用户、角色弹窗校验与 Esc 关闭')

  await page.goto(base + '/vulns/lookup')
  await expect(page.getByLabel('包名')).toHaveValue('lodash')
  await expect(page.getByLabel('精确版本')).toHaveValue('4.17.20')
  await page.getByRole('button', { name: '实时查询' }).click()
  await expect(page.locator('.lookup-list-item').first()).toBeVisible({ timeout: 90000 })
  await expect(page.locator('.lookup-list-item').first()).toContainText(/GHSA-|CVE-/)
  await expect(page.locator('.lookup-detail')).toBeVisible()
  await expect(page.locator('.lookup-detail')).toContainText(/GHSA-|CVE-/)
  await page.getByRole('tab', { name: '按标准 PURL 查询' }).click()
  const purlInput = page.locator('#purl')
  await purlInput.fill('pkg:npm/lodash')
  await page.getByRole('button', { name: '实时查询' }).click()
  await expect(page.getByText(/准确版本|PURL 不合法/).first()).toBeVisible()
  await purlInput.fill('pkg:npm/lodash@4.17.20')
  await page.getByRole('button', { name: '实时查询' }).click()
  await expect(page.locator('.lookup-list-item').first()).toBeVisible({ timeout: 90000 })
  await expect(page.locator('.lookup-list-item').first()).toContainText(/GHSA-|CVE-/)
  await expect(page.locator('.lookup-detail')).toBeVisible()
  await expect(page.locator('.lookup-detail')).toContainText(/GHSA-|CVE-/)
  await screenshot(page, '04-online-osv-result')
  await pass('组件信息与 PURL 两种查询、错误校验及真实 OSV 页面结果')

  await page.goto(base + '/settings/integrations')
  const llmCard = page.locator('.ant-card').filter({ hasText: 'AI Agent · OpenAI 兼容模型' })
  await llmCard.getByRole('button', { name: '配置' }).click()
  const llmDialog = page.getByRole('dialog', { name: /配置 AI Agent/ })
  await expect(llmDialog.getByLabel('模型名称')).toHaveValue('local-acceptance-model')
  const secretField = llmDialog.getByLabel('LLM API Key')
  await expect(secretField).toHaveValue('')
  await expect(llmDialog.getByText('留空保留已保存凭证')).toBeVisible()
  await screenshot(page, '05-llm-redacted-config')
  await page.keyboard.press('Escape')
  await expect(llmDialog).toBeHidden()
  await llmCard.getByRole('button', { name: '测试连接' }).click()
  await expect(page.getByText(/连接测试成功/)).toBeVisible()
  await pass('AI 配置密钥不回显、Esc 与真实连通性')

  const statePath = path.join(runtime, 'acceptance-state.json')
  if (!existsSync(statePath)) throw new Error('HTTP acceptance did not produce acceptance-state.json; inspect its log before browser detail tests')
  const state = JSON.parse(readFileSync(statePath, 'utf8'))
  await page.goto(base + '/tasks/' + state.task_id)
  await expect(page.getByRole('heading', { name: '五语言真实源码验收', exact: true }).last()).toBeVisible()
  await expect(page.getByText('已完成', { exact: true }).first()).toBeVisible()
  await screenshot(page, '06-task-vulnerabilities')
  await page.getByRole('tab', { name: /组件与依赖树/ }).click()
  await expect(page.getByText('版本约束未锁定，不参与精确匹配').first()).toBeVisible()
  const componentPanel = page.getByRole('tabpanel', { name: /组件与依赖树/ })
  const vulnerableComponent = componentPanel.locator('.ant-table-row').filter({ hasText: 'log4j-core' }).first()
  const componentHeaders = await componentPanel.locator('thead th').allTextContents()
  const vulnerabilityColumn = componentHeaders.findIndex((title) => title.trim() === '关联漏洞')
  expect(vulnerabilityColumn).toBeGreaterThanOrEqual(0)
  await expect(vulnerableComponent.locator('td').nth(vulnerabilityColumn)).toHaveText(/^[1-9]\d*$/)
  await screenshot(page, '07-task-components')
  await page.getByText('依赖树', { exact: true }).click()
  await expect(page.locator('.dependency-tree')).toBeVisible()
  await page.getByRole('tab', { name: 'AI 安全评估报告' }).click()
  await expect(page.getByText('全局安全评估与修复优先级')).toBeVisible()
  await page.getByRole('button', { name: /生成 AI 全局总结|重新生成全局总结/ }).click()
  await expect(page.getByText('最新全局安全评估')).toBeVisible({ timeout: 30000 })
  await expect(page.locator('.ai-panel').filter({ hasText: '最新全局安全评估' })).toContainText('本地测试模型')
  await screenshot(page, '08-task-ai-summary')
  await page.getByRole('tab', { name: '执行日志' }).click()
  await expect(page.getByText(/恢复 .* 条人工处置/)).toBeVisible()
  await screenshot(page, '09-task-logs')
  await pass('任务漏洞、组件约束、依赖树、AI 摘要和恢复日志')

  await page.getByRole('tab', { name: /漏洞风险/ }).click()
  await page.getByRole('button', { name: '详情 & AI' }).first().click()
  const drawer = page.getByRole('dialog', { name: '漏洞详情与 AI 研判' })
  await expect(drawer).toBeVisible()
  await expect(drawer.getByText('人工处置与整改 SLA', { exact: true })).toBeVisible()
  await drawer.getByRole('button', { name: /重新研判|启动 AI Agent 深度研判/ }).click()
  await expect(drawer).toContainText('调用 search_code_usage', { timeout: 30000 })
  await expect(drawer).toContainText('本地测试模型通过', { timeout: 30000 })
  await expect(drawer.getByRole('button', { name: '复制 Markdown' })).toBeVisible({ timeout: 30000 })
  await expect(drawer.locator('.stream-box')).toHaveCount(0)
  await expect(drawer.locator('.evidence-card')).toContainText('JndiLookup')
  await screenshot(page, '10-vulnerability-ai-evidence')
  const statusSelect = drawer.locator('#status').locator('xpath=ancestor::div[contains(@class,"ant-select-selector")]')
  await statusSelect.click()
  await page.locator('.ant-select-dropdown:visible .ant-select-item-option').filter({ hasText: /^已确认$/ }).click()
  await drawer.getByLabel('处置说明').fill('浏览器人工处置验收')
  await drawer.getByRole('button', { name: '保存处置结果' }).click()
  await expect(page.getByText('漏洞处置、整改人与 SLA 已保存')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(drawer).toBeHidden()
  await pass('漏洞抽屉、AI 流式工具过程、人工处置与 Esc')

  const downloadPromise = page.waitForEvent('download')
  await page.getByRole('button', { name: /CycloneDX SBOM/ }).click()
  const download = await downloadPromise
  const sbomPath = path.join(runtime, 'browser-sbom.json')
  await download.saveAs(sbomPath)
  const sbom = JSON.parse(readFileSync(sbomPath, 'utf8'))
  if (sbom.bomFormat !== 'CycloneDX' || sbom.specVersion !== '1.7') throw new Error('Browser SBOM download is invalid')
  await pass('浏览器 SBOM 下载与 JSON 校验', { filename: download.suggestedFilename(), components: sbom.components.length })

  await page.goto(base + '/audit-logs')
  await page.getByRole('button', { name: '查看详情' }).first().click()
  await expect(page.getByRole('dialog')).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()
  await page.setViewportSize({ width: 1024, height: 900 })
  await page.goto(base + '/dashboard')
  await expect(page.locator('canvas').first()).toBeVisible()
  await noOverflow(page, '1024 dashboard')
  await screenshot(page, '11-dashboard-1024')
  await pass('审计详情、Esc 与 1024 桌面布局')

  for (const width of [375, 768]) {
    const mobile = await browser.newPage({ viewport: { width, height: 812 }, deviceScaleFactor: 1 })
    observe(mobile)
    await mobile.goto(base + '/login')
    await noOverflow(mobile, `${width} login`)
    await screenshot(mobile, `12-login-${width}`)
    await login(mobile)
    await expect(mobile.locator('canvas').first()).toBeVisible()
    await noOverflow(mobile, `${width} dashboard`)
    await screenshot(mobile, `13-dashboard-${width}`)
    await mobile.getByRole('button', { name: '打开菜单' }).click()
    await expect(mobile.locator('.mobile-nav-drawer')).toBeVisible()
    await screenshot(mobile, `14-navigation-${width}`)
    await mobile.locator('.mobile-nav-drawer').getByText('扫描任务中心', { exact: true }).click()
    await expect(mobile).toHaveURL(/\/tasks$/)
    await expect(mobile.locator('.mobile-nav-drawer')).toBeHidden()
    await noOverflow(mobile, `${width} tasks`)
    await mobile.close()
  }
  await pass('375 与 768 登录、看板、移动导航与横向溢出检查')

  await logout(page)
  await expect(page.locator('.ant-message')).toContainText('退出', { timeout: 1000 }).catch(() => {})
  await pass('账号菜单与本地退出流程')
  await page.close()
}

try {
  await main()
  if (errors.length) throw new Error('Unexpected browser errors: ' + JSON.stringify(errors, null, 2))
  writeFileSync(path.join(runtime, 'browser-acceptance.json'), JSON.stringify({ checks: report, errors }, null, 2))
  console.log(`ALL ${report.length} BROWSER ACCEPTANCE GROUPS PASSED`)
} catch (error) {
  writeFileSync(path.join(runtime, 'browser-acceptance-failure.json'), JSON.stringify({ checks: report, errors, failure: String(error), stack: error.stack }, null, 2))
  throw error
} finally {
  await browser.close()
}
