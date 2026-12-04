import { chromium, expect } from '@playwright/test'
import { existsSync, mkdirSync } from 'node:fs'
import path from 'node:path'
const edge = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'
if (!existsSync(edge)) throw new Error('Local Microsoft Edge is required')
const out = path.resolve('../.runtime/screenshots')
mkdirSync(out, { recursive: true })
const password = process.env.SCAGENT_ACCEPTANCE_ADMIN_PASSWORD
if (!password) throw new Error('Set SCAGENT_ACCEPTANCE_ADMIN_PASSWORD for the local acceptance account')
const browser = await chromium.launch({ executablePath: edge, headless: true, args: ['--disable-dev-shm-usage'] })
const page = await browser.newPage({ viewport: { width: 1527, height: 1000 } })
const errors = []
page.on('pageerror', error => errors.push(error.message))
page.on('console', message => { if (message.type() === 'error') errors.push(message.text()) })
try {
  await page.goto('http://127.0.0.1:7101/login')
  await page.getByLabel('账号或邮箱').fill('admin')
  await page.getByLabel('密码', { exact: true }).fill(password)
  await page.getByRole('button', { name: '安全登录' }).click()
  await expect(page).toHaveURL(/\/dashboard$/)
  await expect(page.getByText('欢迎，系统管理员', { exact: true })).toHaveCount(0, { timeout: 10000 })
  await page.goto('http://127.0.0.1:7101/tasks')
  const responsePromise = page.waitForResponse(response => response.url().includes('/api/v1/tasks?'))
  await page.getByPlaceholder('搜索任务名称或编号').fill('Gitee 主流验收')
  await page.locator('.filter-bar').getByRole('button', { name: /查询/ }).click()
  await responsePromise
  const rows = page.locator('tbody tr.ant-table-row')
  await expect(rows).toHaveCount(2)
  await expect(rows.filter({ hasText: 'RuoYi-Vue' })).toContainText('已完成')
  await expect(rows.filter({ hasText: 'Hutool' })).toContainText('已完成')
  await page.screenshot({ path: path.join(out, 'gitee-mainstream-tasks.png'), fullPage: true, animations: 'disabled' })
  await rows.filter({ hasText: 'RuoYi-Vue' }).getByRole('button', { name: '结果', exact: true }).click()
  await expect(page).toHaveURL(/\/tasks\/11$/)
  await expect(page.getByRole('heading', { name: 'RuoYi-Vue · Gitee 主流验收', exact: true })).toBeVisible()
  await expect(page.locator('.task-metric').filter({ hasText: '开源组件' })).toContainText('302')
  await expect(page.locator('.task-metric').filter({ hasText: '漏洞命中' })).toContainText('26')
  await page.screenshot({ path: path.join(out, 'gitee-ruoyi-detail.png'), fullPage: true, animations: 'disabled' })
  if (errors.length) throw new Error(JSON.stringify(errors))
  console.log(JSON.stringify({ passed: true, errors, tasks: 2, ruoyi: { components: 302, vulnerabilities: 26 } }, null, 2))
} finally { await browser.close() }
