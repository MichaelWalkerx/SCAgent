import { useState } from 'react'
import { Button, Card, DatePicker, Descriptions, Drawer, Input, Select, Table, Tag } from 'antd'
import { SearchOutlined } from '@ant-design/icons'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import dayjs from 'dayjs'
import type { Dayjs } from 'dayjs'
import { api } from '@/lib/api'
import { formatTime } from '@/lib/constants'
import { QueryState } from '@/components/common'
import WorkspaceHeader from '@/components/WorkspaceHeader'
import type { AuditLog, Page } from '@/types'

export default function AuditLogPage() {
  const [filters, setFilters] = useState({ keyword: '', action: '', resource: '', from: '', to: '' })
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [selected, setSelected] = useState<AuditLog | null>(null)
  const navigate = useNavigate()
  const query = useQuery({ queryKey: ['audit-logs', filters, page, pageSize], queryFn: () => api<Page<AuditLog>>({ url: '/audit-logs', params: { ...filters, page, page_size: pageSize } }), placeholderData: keepPreviousData })
  const setDates = (dates: null | [Dayjs | null, Dayjs | null]) => { setFilters({ ...filters, from: dates?.[0]?.startOf('day').toISOString() ?? '', to: dates?.[1]?.endOf('day').toISOString() ?? '' }); setPage(1) }
  const detail = selected?.detail_json && typeof selected.detail_json === 'object' ? selected.detail_json as Record<string, unknown> : {}
  const hasDiff = detail && ('before' in detail || 'after' in detail)

  return <>
    <WorkspaceHeader title="组织架构与权限中心" description="登录、扫描控制、凭证变更、角色分配与系统配置操作留痕。" tabs={[{ key: 'depts', label: '部门组织' }, { key: 'users', label: '用户管理' }, { key: 'roles', label: '角色与权限矩阵' }, { key: 'audit', label: '审计日志' }]} value="audit" onChange={(key) => { const routes = { depts: '/iam/departments', users: '/iam/users', roles: '/iam/roles' }; if (routes[key as keyof typeof routes]) navigate(routes[key as keyof typeof routes]) }} />
    <Card className="workspace-toolbar" styles={{ body: { padding: 12 } }}><Input allowClear prefix={<SearchOutlined />} placeholder="用户名或资源 ID" className="workspace-search" onChange={(event) => { setFilters({ ...filters, keyword: event.target.value }); setPage(1) }} /><Select allowClear showSearch className="w-52" placeholder="操作类型" options={['LOGIN', 'LOGOUT', 'PASSWORD_CHANGE', 'TASK_CREATE', 'TASK_START', 'TASK_CANCEL', 'TASK_DELETE', 'VULN_TRIAGE', 'AI_ANALYZE', 'GIT_CONFIG_CREATE', 'GIT_CONFIG_UPDATE', 'GIT_CONFIG_DELETE', 'GIT_CONFIG_TEST', 'INTEGRATION_UPDATE', 'INTEGRATION_TEST', 'USER_CREATE', 'USER_UPDATE', 'USER_RESET_PASSWORD', 'DEPARTMENT_CREATE', 'DEPARTMENT_UPDATE', 'DEPARTMENT_DELETE', 'ROLE_CREATE', 'ROLE_UPDATE'].map((value) => ({ value, label: value }))} onChange={(value) => { setFilters({ ...filters, action: value ?? '' }); setPage(1) }} /><Select allowClear className="w-40" placeholder="资源类型" options={['auth', 'task', 'task_vulnerability', 'ai_analysis', 'git_config', 'integration', 'user', 'department', 'role'].map((value) => ({ value, label: value }))} onChange={(value) => { setFilters({ ...filters, resource: value ?? '' }); setPage(1) }} /><DatePicker.RangePicker onChange={(value) => setDates(value as [Dayjs | null, Dayjs | null] | null)} presets={[{ label: '今天', value: [dayjs().startOf('day'), dayjs().endOf('day')] }, { label: '近 7 天', value: [dayjs().subtract(6, 'day'), dayjs()] }]} /><Button icon={<SearchOutlined />} onClick={() => query.refetch()}>查询</Button></Card>
    <Card className="audit-table-card"><QueryState loading={query.isLoading} error={query.error}><Table<AuditLog> rowKey="id" dataSource={query.data?.items ?? []} scroll={{ x: 1050 }} pagination={{ current: page, pageSize, total: query.data?.total ?? 0, showSizeChanger: true, showTotal: (total) => `共 ${total} 条审计记录`, onChange: (next, size) => { setPage(next); setPageSize(size) } }} columns={[{ title: '时间', dataIndex: 'created_at', width: 180, render: formatTime }, { title: '操作人', dataIndex: 'username', width: 130 }, { title: '操作', dataIndex: 'action', width: 190, render: (value) => <Tag color="blue">{value}</Tag> }, { title: '资源', width: 190, render: (_, row) => <span className="font-mono-code text-xs">{row.resource}{row.resource_id && ` / ${row.resource_id}`}</span> }, { title: '来源 IP', dataIndex: 'ip_address', width: 130 }, { title: '详情', render: (_, row) => <Button type="link" onClick={() => setSelected(row)}>查看详情</Button> }]} /></QueryState></Card>
    <Drawer title={selected ? `${selected.action} · ${formatTime(selected.created_at)}` : '审计详情'} width={Math.min(720, window.innerWidth)} open={!!selected} onClose={() => setSelected(null)} destroyOnHidden>
      {selected && <div className="stack-20"><Descriptions bordered size="small" column={{ xs: 1, sm: 2 }} items={[{ key: 'user', label: '操作人', children: selected.username }, { key: 'ip', label: '来源 IP', children: selected.ip_address || '—' }, { key: 'resource', label: '资源', children: `${selected.resource} / ${selected.resource_id || '—'}` }, { key: 'action', label: '操作类型', children: <Tag color="blue">{selected.action}</Tag> }]} />{hasDiff ? <div className="audit-diff-grid"><section><h4>变更前</h4><pre>{JSON.stringify(detail.before ?? null, null, 2)}</pre></section><section><h4>变更后</h4><pre>{JSON.stringify(detail.after ?? detail, null, 2)}</pre></section></div> : <section><h4>操作详情</h4><pre className="audit-json">{JSON.stringify(selected.detail_json, null, 2)}</pre></section>}</div>}
    </Drawer>
  </>
}
