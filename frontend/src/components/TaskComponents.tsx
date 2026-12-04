import { useState } from 'react'
import { Input, Segmented, Select, Table, Tag, Tree } from 'antd'
import type { TreeDataNode } from 'antd'
import { ApartmentOutlined, SearchOutlined, TableOutlined } from '@ant-design/icons'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { ecosystemNames, resolutionSourceColors, resolutionSourceNames } from '@/lib/constants'
import { CopyText, QueryState } from '@/components/common'
import type { Component, Page } from '@/types'

type Graph = { items: Component[]; edges: Array<{ parent_id: number; child_id: number }>; root_ids: number[] }
type Filters = { keyword: string; ecosystem: string; is_direct: string; has_vuln: string; resolution_source: string }

export default function TaskComponents({ taskId }: { taskId: number }) {
  const [mode, setMode] = useState('table')
  const [filters, setFilters] = useState<Filters>({ keyword: '', ecosystem: '', is_direct: '', has_vuln: '', resolution_source: '' })
  const [page, setPage] = useState(1)
  const list = useQuery({ queryKey: ['components', taskId, filters, page], queryFn: () => api<Page<Component>>({ url: `/tasks/${taskId}/components`, params: { ...filters, page, page_size: 20 } }), placeholderData: keepPreviousData, enabled: mode === 'table' })
  const tree = useQuery({ queryKey: ['components', taskId, filters, 'tree'], queryFn: () => api<Graph>({ url: `/tasks/${taskId}/components`, params: { ...filters, tree: true } }), enabled: mode === 'tree' })
  const graph = tree.data
  const updateFilter = (key: keyof Filters, value: string) => { setFilters({ ...filters, [key]: value }); setPage(1) }
  const sourceTag = (component: Component) => <Tag color={resolutionSourceColors[component.resolution_source]}>{resolutionSourceNames[component.resolution_source] ?? component.resolution_source}</Tag>
  const buildNodes = (id: number, seen = new Set<number>()): TreeDataNode[] => {
    const component = graph?.items.find((item) => item.id === id)
    if (!component || seen.has(id)) return []
    const nextSeen = new Set(seen).add(id)
    return [{
      key: id,
      title: <span><span className="font-medium">{component.name}@{component.version || '版本未知'}</span> <Tag>{ecosystemNames[component.ecosystem] ?? component.ecosystem}</Tag>{sourceTag(component)}{component.dependency_depth > 1 && <Tag>深度 {component.dependency_depth}</Tag>}{(component.vulnerability_count ?? 0) > 0 && <Tag color="orange">{component.vulnerability_count} 漏洞</Tag>}<div className="font-mono-code text-xs text-slate-400">{component.manifest_path}</div></span>,
      children: (graph?.edges.filter((edge) => edge.parent_id === id) ?? []).flatMap((edge) => buildNodes(edge.child_id, nextSeen)),
    }]
  }
  return <>
    <div className="filter-bar">
      <Segmented value={mode} onChange={(value) => setMode(value)} options={[{ value: 'table', label: <span><TableOutlined /> 平铺清单</span> }, { value: 'tree', label: <span><ApartmentOutlined /> 依赖树</span> }]} />
      <Input allowClear prefix={<SearchOutlined />} className="w-56" placeholder="组件名或 PURL" onChange={(event) => updateFilter('keyword', event.target.value)} />
      <Select allowClear className="w-36" placeholder="语言生态" options={['maven', 'python', 'php', 'go', 'npm'].map((value) => ({ value, label: ecosystemNames[value] }))} onChange={(value) => updateFilter('ecosystem', value ?? '')} />
      <Select allowClear className="w-36" placeholder="依赖类型" options={[{ value: 'true', label: '直接依赖' }, { value: 'false', label: '传递依赖' }]} onChange={(value) => updateFilter('is_direct', value ?? '')} />
      <Select allowClear className="w-40" placeholder="解析来源" options={Object.entries(resolutionSourceNames).map(([value, label]) => ({ value, label }))} onChange={(value) => updateFilter('resolution_source', value ?? '')} />
      <Select allowClear className="w-36" placeholder="漏洞状态" options={[{ value: 'true', label: '存在漏洞' }, { value: 'false', label: '未发现漏洞' }]} onChange={(value) => updateFilter('has_vuln', value ?? '')} />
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
        { title: '许可证', dataIndex: 'license', width: 100, render: (value) => value || '未声明' },
        { title: '引入方式', key: 'is_direct', width: 110, render: (_, row) => row.is_direct ? <Tag color="blue">直接依赖</Tag> : <Tag>传递 · 深度 {row.dependency_depth}</Tag> },
        { title: '关联漏洞', dataIndex: 'vulnerability_count', width: 90, render: (value) => value ? <Tag color="orange">{value}</Tag> : <span className="text-slate-400">0</span> },
        { title: '所在清单', dataIndex: 'manifest_path', width: 220, render: (value) => <CopyText text={value} /> },
      ]}
    /></QueryState> : <QueryState loading={tree.isLoading} error={tree.error} empty={!graph?.items.length} emptyText="当前筛选条件下没有组件"><div className="dependency-tree"><Tree showLine defaultExpandAll treeData={graph?.root_ids.flatMap((id) => buildNodes(id)) ?? []} /></div></QueryState>}
  </>
}
