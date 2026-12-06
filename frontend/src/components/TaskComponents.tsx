import { useMemo, useState } from 'react'
import type { Key } from 'react'
import { Alert, Button, Input, Segmented, Select, Table, Tag, Tree } from 'antd'
import type { TreeDataNode } from 'antd'
import { ApartmentOutlined, FileTextOutlined, SearchOutlined, TableOutlined } from '@ant-design/icons'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { ecosystemNames, resolutionSourceColors, resolutionSourceNames } from '@/lib/constants'
import { CopyText, QueryState } from '@/components/common'
import type { Component, Page } from '@/types'

type DependencyManifest = { manifest_path: string; root_ids: number[] }
type Graph = {
  items: Component[]
  edges: Array<{ parent_id: number; child_id: number }>
  root_ids: number[]
  manifests: DependencyManifest[]
  matched_ids: number[]
  matched_total: number
  filtered: boolean
  total: number
  truncated: boolean
}
type Filters = { keyword: string; ecosystem: string; is_direct: string; has_vuln: string; resolution_source: string }
type ViewMode = 'table' | 'tree'

function sourceTag(component: Component) {
  return <Tag color={resolutionSourceColors[component.resolution_source]}>{resolutionSourceNames[component.resolution_source] ?? component.resolution_source}</Tag>
}

export default function TaskComponents({ taskId }: { taskId: number }) {
  const [mode, setMode] = useState<ViewMode>('table')
  const [filters, setFilters] = useState<Filters>({ keyword: '', ecosystem: '', is_direct: '', has_vuln: '', resolution_source: '' })
  const [page, setPage] = useState(1)
  const [manualExpansion, setManualExpansion] = useState<{ scope: string; keys: Key[] } | null>(null)
  const list = useQuery({ queryKey: ['components', taskId, filters, page], queryFn: () => api<Page<Component>>({ url: `/tasks/${taskId}/components`, params: { ...filters, page, page_size: 20 } }), placeholderData: keepPreviousData, enabled: mode === 'table' })
  const tree = useQuery({ queryKey: ['components', taskId, filters, 'tree'], queryFn: () => api<Graph>({ url: `/tasks/${taskId}/components`, params: { ...filters, tree: true } }), enabled: mode === 'tree' })
  const graph = tree.data
  const updateFilter = (key: keyof Filters, value: string) => { setFilters((current) => ({ ...current, [key]: value })); setPage(1) }

  const treeData = useMemo<TreeDataNode[]>(() => {
    if (!graph) return []
    const components = new Map(graph.items.map((item) => [item.id, item]))
    const children = new Map<number, number[]>()
    graph.edges.forEach((edge) => children.set(edge.parent_id, [...(children.get(edge.parent_id) ?? []), edge.child_id]))
    const matched = new Set(graph.matched_ids)
    const buildNodes = (id: number, seen: Set<number>, parentKey: string): TreeDataNode[] => {
      const component = components.get(id)
      if (!component || seen.has(id)) return []
      const key = `${parentKey}/${id}`
      const nextSeen = new Set(seen).add(id)
      return [{
        key,
        title: <span className="inline-flex flex-wrap items-center gap-1 py-0.5">
          <span className={graph.filtered && matched.has(id) ? 'font-semibold text-blue-700' : 'font-medium'}>{component.name}@{component.version || '版本未知'}</span>
          <Tag>{ecosystemNames[component.ecosystem] ?? component.ecosystem}</Tag>
          {sourceTag(component)}
          {component.dependency_depth > 1 && <Tag>深度 {component.dependency_depth}</Tag>}
          {(component.vulnerability_count ?? 0) > 0 && <Tag color="orange">{component.vulnerability_count} 漏洞</Tag>}
          {graph.filtered && matched.has(id) && <Tag color="blue">匹配</Tag>}
        </span>,
        children: (children.get(id) ?? []).flatMap((childID) => buildNodes(childID, nextSeen, key)),
      }]
    }
    return graph.manifests.map((manifest, index) => {
      const key = `manifest:${index}:${manifest.manifest_path}`
      return {
        key,
        title: <span className="inline-flex flex-wrap items-center gap-2 font-semibold text-slate-700"><FileTextOutlined className="text-blue-500" />{manifest.manifest_path}<Tag>{manifest.root_ids.length} 个根组件</Tag></span>,
        children: manifest.root_ids.flatMap((id) => buildNodes(id, new Set(), key)),
      }
    })
  }, [graph])

  const allTreeKeys = useMemo(() => {
    const keys: Key[] = []
    const visit = (nodes: TreeDataNode[]) => nodes.forEach((node) => { keys.push(node.key); if (node.children) visit(node.children) })
    visit(treeData)
    return keys
  }, [treeData])
  const expandByDefault = !!graph && (graph.filtered || graph.root_ids.length <= 30)
  const expansionScope = `${taskId}:${mode}:${JSON.stringify(filters)}`
  const expandedKeys = manualExpansion?.scope === expansionScope ? manualExpansion.keys : expandByDefault ? allTreeKeys : []
  const setExpandedKeys = (keys: Key[]) => setManualExpansion({ scope: expansionScope, keys })

  return <>
    <div className="filter-bar">
      <Segmented value={mode} onChange={(value) => setMode(value as ViewMode)} options={[{ value: 'table', label: <span><TableOutlined /> 平铺清单</span> }, { value: 'tree', label: <span><ApartmentOutlined /> 依赖树</span> }]} />
      <Input allowClear prefix={<SearchOutlined />} className="w-56" placeholder="组件名或 PURL" value={filters.keyword} onChange={(event) => updateFilter('keyword', event.target.value)} />
      <Select allowClear className="w-36" placeholder="语言生态" value={filters.ecosystem || undefined} options={['maven', 'python', 'php', 'go', 'npm', 'cargo', 'nuget', 'conan', 'generic'].map((value) => ({ value, label: ecosystemNames[value] }))} onChange={(value) => updateFilter('ecosystem', value ?? '')} />
      <Select allowClear className="w-36" placeholder="依赖类型" value={filters.is_direct || undefined} options={[{ value: 'true', label: '直接依赖' }, { value: 'false', label: '传递依赖' }]} onChange={(value) => updateFilter('is_direct', value ?? '')} />
      <Select allowClear className="w-40" placeholder="解析来源" value={filters.resolution_source || undefined} options={Object.entries(resolutionSourceNames).map(([value, label]) => ({ value, label }))} onChange={(value) => updateFilter('resolution_source', value ?? '')} />
      <Select allowClear className="w-36" placeholder="漏洞状态" value={filters.has_vuln || undefined} options={[{ value: 'true', label: '存在漏洞' }, { value: 'false', label: '未发现漏洞' }]} onChange={(value) => updateFilter('has_vuln', value ?? '')} />
    </div>
    {mode === 'table' ? <QueryState loading={list.isLoading} error={list.error}><Table<Component>
      rowKey="id"
      dataSource={list.data?.items ?? []}
      scroll={{ x: 1450 }}
      pagination={{ current: page, pageSize: 20, total: list.data?.total ?? 0, onChange: setPage, showTotal: (total) => `共 ${total} 个组件` }}
      columns={[
        { title: '组件名称', fixed: 'left', width: 240, render: (_, row) => <div><div className="font-semibold">{row.name}</div><div className="text-xs text-slate-400">{row.version || '版本未知'}</div></div> },
        { title: '生态', dataIndex: 'ecosystem', width: 120, render: (value) => <Tag>{ecosystemNames[value] ?? value}</Tag> },
        { title: '标准 PURL', dataIndex: 'purl', width: 300, render: (value, row) => value ? <CopyText text={value} /> : <div className="max-w-72 text-xs text-amber-600">{row.unresolved_reason || '版本约束未锁定，不参与精确匹配'}</div> },
        { title: '解析来源', key: 'resolution_source', width: 145, render: (_, row) => <div>{sourceTag(row)}{row.resolution_source === 'AI_INFERRED' && <div className="mt-1 text-xs text-orange-500">置信度 {Math.round(row.confidence * 100)}%</div>}</div> },
        { title: 'Scope', dataIndex: 'scope', width: 90, render: (value) => <Tag>{value || 'compile'}</Tag> },
        { title: '许可证 / 合规', dataIndex: 'license', width: 210, render: (_, row) => <div className="flex flex-wrap gap-1"><Tag>{row.license || '未声明'}</Tag><Tag color={row.license_risk === 'STRONG_COPYLEFT' ? 'red' : row.license_risk === 'WEAK_COPYLEFT' ? 'orange' : row.license_risk === 'PERMISSIVE' ? 'green' : 'default'}>{row.license_risk || 'UNKNOWN'}</Tag>{row.has_install_script && <Tag color="volcano">含安装钩子脚本</Tag>}</div> },
        { title: '引入方式', key: 'is_direct', width: 110, render: (_, row) => row.is_direct ? <Tag color="blue">直接依赖</Tag> : <Tag>传递 · 深度 {row.dependency_depth}</Tag> },
        { title: '关联漏洞', dataIndex: 'vulnerability_count', width: 90, render: (value) => value ? <Tag color="orange">{value}</Tag> : <span className="text-slate-400">0</span> },
        { title: '所在清单', dataIndex: 'manifest_path', width: 220, render: (value) => <CopyText text={value} /> },
      ]}
    /></QueryState> : <QueryState loading={tree.isLoading} error={tree.error} empty={!graph?.items.length} emptyText="当前筛选条件下没有组件"><div className="dependency-tree">
      <div className="mb-3 flex flex-wrap items-center gap-2" data-testid="dependency-tree-summary">
        <Tag color="blue">{graph?.total ?? 0} 个组件</Tag>
        <Tag>{graph?.edges.length ?? 0} 条已解析父子关系</Tag>
        {graph?.filtered && <Tag color="processing">匹配 {graph.matched_total} 个，已保留父链</Tag>}
        <span className="text-xs text-slate-500">按清单分组，项目根包不计入开源组件</span>
        <span className="ml-auto inline-flex gap-2"><Button size="small" onClick={() => setExpandedKeys(allTreeKeys)}>展开全部</Button><Button size="small" onClick={() => setExpandedKeys([])}>全部收起</Button></span>
      </div>
      <Alert className="mb-3" type={graph?.truncated ? 'warning' : 'info'} showIcon message={graph?.truncated ? '组件超过 10000 个，当前仅加载前 10000 个，请通过筛选缩小范围。' : graph?.edges.length === 0 && !graph.filtered ? '本次扫描未记录可关联的父子依赖，当前按清单平铺展示。' : '仅展示扫描器已解析的依赖关系；缺失的传递路径不会推测或伪造。'} />
      <div className="dependency-tree-canvas"><Tree showLine height={520} virtual expandedKeys={expandedKeys} onExpand={setExpandedKeys} treeData={treeData} /></div>
    </div></QueryState>}
  </>
}
