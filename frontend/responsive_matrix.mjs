import { chromium, expect } from '@playwright/test'
import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import path from 'node:path'
const base = 'http://127.0.0.1:7101'
const edge = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'
if (!existsSync(edge)) throw new Error('Local Microsoft Edge is required')
const password = process.env.SCAGENT_ACCEPTANCE_ADMIN_PASSWORD
if (!password) throw new Error('Set SCAGENT_ACCEPTANCE_ADMIN_PASSWORD for the local acceptance account')
const runtime = path.resolve('../.runtime')
const screenshots = path.join(runtime, 'screenshots')
mkdirSync(screenshots, { recursive: true })
const browser = await chromium.launch({ executablePath: edge, headless: true, args: ['--disable-dev-shm-usage'] })
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } })
const errors = []
const checks = []
page.setDefaultTimeout(30000)
page.on('pageerror', error => errors.push({ type: 'pageerror', message: error.message }))
page.on('console', message => { if (message.type() === 'error') errors.push({ type: 'console', message: message.text() }) })
page.on('response', response => { if (response.status() >= 400) errors.push({ type: 'http', status: response.status(), url: response.url() }) })
const routes = [
  ['/dashboard', '安全态势总览'], ['/tasks', '扫描任务中心'], ['/tasks/create', '新建扫描任务'],
  ['/vulns/lookup', '在线漏洞情报查询'], ['/git-configs', 'Git 凭证管理'], ['/settings/integrations', '漏洞情报与 AI 集成'],
  ['/iam/departments', '部门组织管理'], ['/iam/users', '用户与角色分配'], ['/iam/roles', '角色与 RBAC'],
  ['/audit-logs', '系统审计日志'], ['/tasks/3', '五语言真实源码验收'],
]
try {
  await page.goto(base + '/login')
  await page.getByLabel('账号或邮箱').fill('admin')
  await page.getByLabel('密码', { exact: true }).fill(password)
  await page.getByRole('button', { name: '安全登录' }).click()
  await expect(page).toHaveURL(/\/dashboard$/)
  await expect(page.getByText('欢迎，系统管理员', { exact: true })).toHaveCount(0, { timeout: 10000 })
  await page.getByRole('button', { name: '凭证与情报源', exact: true }).click()
  await expect(page.getByRole('menuitem', { name: /集成配置/ })).toBeVisible()
  await page.keyboard.press('Escape')
  await page.getByRole('button', { name: '组织与权限', exact: true }).click()
  await expect(page.getByRole('menuitem', { name: /部门组织/ })).toBeVisible()
  await page.keyboard.press('Escape')
  checks.push({ check: 'desktop dropdown real click and Escape', passed: true })

  for (const width of [375, 768, 1024, 1440, 1527]) {
    await page.setViewportSize({ width, height: 1000 })
    for (const [route, title] of routes) {
      try {
        await page.goto(base + route)
        await expect(page.getByRole('heading', { name: title, exact: true }).last()).toBeVisible()
        await expect(page.locator('.ant-spin-spinning')).toHaveCount(0)
        const dimensions = await page.evaluate(() => ({ viewport: innerWidth, document: document.documentElement.scrollWidth, body: document.body.scrollWidth }))
        if (Math.max(dimensions.document, dimensions.body) > dimensions.viewport + 1) throw new Error('horizontal overflow ' + JSON.stringify(dimensions))
        checks.push({ route, width, passed: true, dimensions })
      } catch (error) {
        const name = `matrix-failure-${route.replaceAll('/', '-')}-${width}.png`
        await page.screenshot({ path: path.join(screenshots, name), fullPage: true, animations: 'disabled' })
        throw new Error(`${route} @ ${width}: ${error}`)
      }
    }
  }
  if (errors.length) throw new Error(JSON.stringify(errors))
  writeFileSync(path.join(runtime, 'responsive-matrix.json'), JSON.stringify({ passed: true, errors, checks }, null, 2))
  console.log(JSON.stringify({ passed: true, routeChecks: checks.length - 1, navigationChecks: 1, errors }, null, 2))
} catch (error) {
  writeFileSync(path.join(runtime, 'responsive-matrix.json'), JSON.stringify({ passed: false, errors, checks, failure: String(error) }, null, 2))
  throw error
} finally { await browser.close() }
