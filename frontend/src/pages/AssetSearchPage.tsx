import { useState } from 'react'
import { App as AntdApp, Button, Empty, Input, Select, Statistic, Switch, Table, Tag } from 'antd'
import { DownloadOutlined, SearchOutlined, ThunderboltOutlined } from '@ant-design/icons'
import { keepPreviousData, useMutation, useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import { api, downloadAssetSearch, errorMessage } from '@/lib/api'
import { ecosystemNames } from '@/lib/constants'
import { CopyText, PageHeading, Panel, QueryState } from '@/components/common'
import type { AssetSearchResult, Department } from '@/types'

type Filters = { keyword: string; ecosystem: string; version_prefix: string; version_range: string; dept_id?: number; latest_only: boolean }
const initialFilters: Filters = { keyword: '', ecosystem: '', version_prefix: '', version_range: '', latest_only: true }
const presets = ['log4j-core', 'fastjson', 'spring-webmvc', 'lodash']

function flattenDepartments(departments: Department[]): Array<{ value: number; label: string }> {
  return departments.flatMap((department) => [{ value: department.id, label: department.name }, ...flattenDepartments(department.children ?? [])])
}

export default function AssetSearchPage() {
  const [draft, setDraft] = useState<Filters>(initialFilters)
  const [filters, setFilters] = useState<Filters>(initialFilters)
  const [page, setPage] = useState(1)
  const navigate = useNavigate()
  const { message } = AntdApp.useApp()
  const departments = useQuery({ queryKey: ['asset-search-departments'], queryFn: () => api<Department[]>({ url: '/departments/tree' }) })
  const query = useQuery({
    queryKey: ['asset-search', filters, page],
    queryFn: () => api<AssetSearchResult>({ url: '/assets/components/search', params: { ...filters, page, page_size: 20 } }),
    enabled: !!filters.keyword.trim(),
    placeholderData: keepPreviousData,
  })
  const exportFile = useMutation({
    mutationFn: () => downloadAssetSearch(filters),
    onSuccess: () => message.success('组件反查 Excel 已导出'),
    onError: (error) => message.error(errorMessage(error)),
  })
  const updateDraft = (key: keyof Filters, value: unknown) => setDraft((current) => ({ ...current, [key]: value }))
  const search = () => {
    if (!draft.keyword.trim()) { message.warning('请输入组件名或完整 PURL'); return }
    setPage(1)
    setFilters({ ...draft, keyword: draft.keyword.trim() })
  }
  const preset = (keyword: string) => {
    const next = { ...draft, keyword }
    setDraft(next); setFilters(next); setPage(1)
  }
  const result = query.data
  return <>
    <PageHeading title="全局组件 0-day 应急反查" description="在当前账号的数据权限范围内，定位最新完成扫描中受影响的任务、部门与精确版本。" extra={<Button icon={<DownloadOutlined />} disabled={!result?.total} loading={exportFile.isPending} onClick={() => exportFile.mutate()}>导出全部命中 Excel</Button>} />
    <Panel className="mb-5">
      <div className="mb-3 flex flex-wrap items-center gap-2"><span className="text-xs font-semibold text-slate-500"><ThunderboltOutlined /> 快捷应急预设：</span>{presets.map((item) => <Button key={item} size="small" onClick={() => preset(item)}>{item}</Button>)}</div>
      <div className="filter-bar">
        <Input allowClear className="w-64" prefix={<SearchOutlined />} placeholder="组件名或完整 PURL" value={draft.keyword} onChange={(event) => updateDraft('keyword', event.target.value)} onPressEnter={search} />
        <Select allowClear className="w-36" placeholder="语言生态" value={draft.ecosystem || undefined} options={['maven', 'npm', 'pypi', 'golang', 'composer'].map((value) => ({ value, label: ecosystemNames[value] ?? value }))} onChange={(value) => updateDraft('ecosystem', value ?? '')} />
        <Select allowClear showSearch className="w-40" placeholder="部门" value={draft.dept_id} options={flattenDepartments(departments.data ?? [])} onChange={(value) => updateDraft('dept_id', value)} />
        <Input allowClear className="w-36" placeholder="版本前缀，如 2.14" value={draft.version_prefix} onChange={(event) => updateDraft('version_prefix', event.target.value)} />
        <Input allowClear className="w-44" placeholder="版本范围，如 <2.17.1" value={draft.version_range} onChange={(event) => updateDraft('version_range', event.target.value)} />
        <span className="text-xs text-slate-500">仅最新扫描 <Switch checked={draft.latest_only} onChange={(value) => updateDraft('latest_only', value)} /></span>
        <Button type="primary" icon={<SearchOutlined />} onClick={search}>立即反查</Button>
      </div>
    </Panel>
    {!filters.keyword ? <Panel><Empty description="输入组件名，或点击上方 0-day 预设开始反查" /></Panel> : <>
      {result && <div className="mb-5 grid grid-cols-2 gap-4 md:grid-cols-4">
        <Panel><Statistic title="受影响任务" value={result.stats.affected_tasks} /></Panel>
        <Panel><Statistic title="涉及部门" value={result.stats.departments} /></Panel>
        <Panel><Statistic title="命中组件记录" value={result.total} /></Panel>
        <Panel><div className="text-xs text-slate-500">不同版本分布</div><div className="mt-2 flex max-h-20 flex-wrap gap-1 overflow-auto">{result.stats.versions.map((item) => <Tag key={item.version} color="blue">{item.version || '未知'}（{item.count}）</Tag>)}</div></Panel>
      </div>}
      <Panel><QueryState loading={query.isLoading} error={query.error} empty={result?.total === 0} emptyText="当前权限范围内未发现匹配组件"><Table rowKey="component_id" dataSource={result?.items ?? []} scroll={{ x: 1350 }} pagination={{ current: page, pageSize: 20, total: result?.total ?? 0, onChange: setPage, showTotal: (total) => `共 ${total} 条命中` }} columns={[
        { title: '任务 / 编号', width: 230, render: (_, row) => <div><div className="font-semibold">{row.task_name}</div><div className="text-xs text-slate-400">{row.task_no}</div></div> },
        { title: '部门 / 负责人', width: 180, render: (_, row) => <div><div>{row.department_name}</div><div className="text-xs text-slate-400">{row.creator_name}</div></div> },
        { title: '组件与精确版本', width: 230, render: (_, row) => <div><div className="font-medium">{row.component_name}</div><Tag color="red">{row.version || '版本未知'}</Tag><Tag>{ecosystemNames[row.ecosystem] ?? row.ecosystem}</Tag></div> },
        { title: 'PURL', dataIndex: 'purl', width: 280, render: (value) => value ? <CopyText text={value} /> : '—' },
        { title: '依赖层级', width: 110, render: (_, row) => row.is_direct ? <Tag color="blue">直接依赖</Tag> : <Tag>传递 · {row.dependency_depth}</Tag> },
        { title: '清单文件', dataIndex: 'manifest_path', width: 220, render: (value) => <CopyText text={value} /> },
        { title: '关联漏洞', dataIndex: 'vulnerability_count', width: 100, render: (value) => value ? <Tag color="orange">{value}</Tag> : 0 },
        { title: '操作', fixed: 'right', width: 100, render: (_, row) => <Button type="link" onClick={() => navigate(`/tasks/${row.task_id}`)}>查看任务</Button> },
      ]} /></QueryState></Panel>
    </>}
  </>
}
