import { chromium, expect } from '@playwright/test'
import { existsSync, mkdirSync } from 'node:fs'
import path from 'node:path'

const base = process.env.SCAGENT_ACCEPTANCE_BASE || 'http://127.0.0.1:7100'
const taskId = process.env.SCAGENT_DEPENDENCY_TASK_ID
const password = process.env.SCAGENT_ACCEPTANCE_ADMIN_PASSWORD
if (!taskId) throw new Error('Set SCAGENT_DEPENDENCY_TASK_ID to a real completed task with dependency edges')
if (!password) throw new Error('Set SCAGENT_ACCEPTANCE_ADMIN_PASSWORD for the local acceptance account')
const edge = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'
if (!existsSync(edge)) throw new Error('Local Microsoft Edge is required')
const screenshots = path.resolve('../.runtime/screenshots')
mkdirSync(screenshots, { recursive: true })
const browser = await chromium.launch({ executablePath: edge, headless: true, args: ['--disable-dev-shm-usage'] })
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } })
const errors = []

function assertReachable(graph) {
  const children = new Map()
  for (const edge of graph.edges) children.set(edge.parent_id, [...(children.get(edge.parent_id) || []), edge.child_id])
  const queue = graph.manifests.flatMap((manifest) => manifest.root_ids)
  const visited = new Set()
  while (queue.length) {
    const id = queue.shift()
    if (visited.has(id)) continue
    visited.add(id)
    queue.push(...(children.get(id) || []))
  }
  expect(visited.size, 'every component must be reachable from a manifest entry').toBe(graph.items.length)
}

async function treeResponse() {
  const response = await page.waitForResponse((response) => response.url().includes(`/api/v1/tasks/${taskId}/components`) && response.url().includes('tree=true') && response.status() === 200)
  return (await response.json()).data
}

try {
  page.on('pageerror', (error) => errors.push({ type: 'pageerror', message: error.message }))
  page.on('console', (message) => { if (message.type() === 'error') errors.push({ type: 'console', message: message.text() }) })
  page.on('response', (response) => { if (response.status() >= 400) errors.push({ type: 'http', status: response.status(), url: response.url() }) })
  page.on('requestfailed', (request) => { if (!request.failure()?.errorText.includes('ERR_ABORTED')) errors.push({ type: 'requestfailed', url: request.url(), message: request.failure()?.errorText }) })

  await page.goto(base + '/login')
  await page.getByLabel('账号或邮箱').fill(process.env.SCAGENT_ACCEPTANCE_ADMIN_USERNAME || 'admin')
  await page.getByLabel('密码', { exact: true }).fill(password)
  await page.getByRole('button', { name: '安全登录' }).click()
  await expect(page).toHaveURL(/\/dashboard$/)
  await page.goto(`${base}/tasks/${taskId}?tab=components`)
  await expect(page.getByText('平铺清单', { exact: true })).toBeVisible()
  const fullPromise = treeResponse()
  await page.getByText('依赖树', { exact: true }).click()
  const full = await fullPromise
  expect(full.items.length).toBeGreaterThan(0)
  expect(full.edges.length).toBeGreaterThan(0)
  expect(full.manifests.length).toBeGreaterThan(1)
  expect(full.filtered).toBe(false)
  assertReachable(full)
  if (full.root_ids.length > 30) await expect(page.locator('.dependency-tree-canvas .ant-tree-treenode:visible')).toHaveCount(full.manifests.length)
  await expect(page.getByTestId('dependency-tree-summary')).toContainText(`${full.total} 个组件`)

  await page.getByRole('button', { name: '展开全部', exact: true }).click()
  await expect.poll(() => page.locator('.dependency-tree-canvas .ant-tree-treenode:visible').count()).toBeGreaterThan(full.manifests.length)
  await page.getByRole('button', { name: '全部收起', exact: true }).click()
  await expect(page.locator('.dependency-tree-canvas .ant-tree-treenode:visible')).toHaveCount(full.manifests.length)
  await page.locator('.dependency-tree-canvas .ant-tree-switcher').first().click()
  await expect.poll(() => page.locator('.dependency-tree-canvas .ant-tree-treenode:visible').count()).toBeGreaterThan(full.manifests.length)
  await page.locator('.dependency-tree').screenshot({ path: path.join(screenshots, 'dependency-tree-desktop.png') })

  const child = full.items.find((item) => item.id === full.edges[0].child_id)
  const parent = full.items.find((item) => item.id === full.edges[0].parent_id)
  const filterPromise = treeResponse()
  await page.getByPlaceholder('组件名或 PURL').fill(child.name)
  const filtered = await filterPromise
  expect(filtered.filtered).toBe(true)
  expect(filtered.matched_ids).toContain(child.id)
  expect(filtered.items.some((item) => item.id === parent.id)).toBe(true)
  expect(filtered.edges.some((edge) => edge.parent_id === parent.id && edge.child_id === child.id)).toBe(true)
  expect(filtered.total).toBe(full.total)
  assertReachable(filtered)
  await expect(page.getByTestId('dependency-tree-summary')).toContainText('已保留父链')
  await expect(page.getByText('匹配', { exact: true }).first()).toBeVisible()

  const emptyPromise = treeResponse()
  await page.getByPlaceholder('组件名或 PURL').fill('component-that-does-not-exist-scagent')
  const empty = await emptyPromise
  expect(empty.items).toHaveLength(0)
  expect(empty.matched_total).toBe(0)
  await expect(page.getByText('当前筛选条件下没有组件')).toBeVisible()

  await page.getByPlaceholder('组件名或 PURL').fill('')
  await expect(page.getByTestId('dependency-tree-summary')).toBeVisible()
  await expect(page.getByTestId('dependency-tree-summary')).not.toContainText('已保留父链')
  await expect(page.getByTestId('dependency-tree-summary')).toContainText(`${full.edges.length} 条已解析父子关系`)
  await page.setViewportSize({ width: 375, height: 812 })
  await page.locator('.dependency-tree').scrollIntoViewIfNeeded()
  const dimensions = await page.evaluate(() => ({ viewport: innerWidth, document: document.documentElement.scrollWidth, body: document.body.scrollWidth }))
  expect(Math.max(dimensions.document, dimensions.body)).toBeLessThanOrEqual(dimensions.viewport + 1)
  await page.locator('.dependency-tree').screenshot({ path: path.join(screenshots, 'dependency-tree-mobile.png') })
  expect(errors, JSON.stringify(errors)).toEqual([])
  console.log('DEPENDENCY TREE ACCEPTANCE PASSED', JSON.stringify({ full: { components: full.items.length, edges: full.edges.length, manifests: full.manifests.length, roots: full.root_ids.length }, filtered: { matched: filtered.matched_total, visibleWithAncestors: filtered.items.length, component: child.name, parent: parent.name }, responsive: dimensions, errors }))
} finally {
  await browser.close()
}
