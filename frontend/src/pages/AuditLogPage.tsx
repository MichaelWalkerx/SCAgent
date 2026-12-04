import { useState } from 'react'
import { App as AntdApp, Button, DatePicker, Input, Select, Table, Tag } from 'antd'
import { SearchOutlined } from '@ant-design/icons'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import dayjs from 'dayjs'
import type { Dayjs } from 'dayjs'
import { api } from '@/lib/api'
import { formatTime } from '@/lib/constants'
import { PageHeading, Panel, QueryState } from '@/components/common'
import type { AuditLog, Page } from '@/types'

export default function AuditLogPage() {
  const { modal } = AntdApp.useApp()
  const [filters, setFilters] = useState({ keyword: '', action: '', resource: '', from: '', to: '' })
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const query = useQuery({ queryKey: ['audit-logs', filters, page, pageSize], queryFn: () => api<Page<AuditLog>>({ url: '/audit-logs', params: { ...filters, page, page_size: pageSize } }), placeholderData: keepPreviousData })
  const setDates = (dates: null | [Dayjs | null, Dayjs | null]) => { setFilters({ ...filters, from: dates?.[0]?.startOf('day').toISOString() ?? '', to: dates?.[1]?.endOf('day').toISOString() ?? '' }); setPage(1) }
  return <><PageHeading title="系统审计日志" description="登录、扫描控制、凭证变更、角色分配与系统配置等操作留痕。" /><Panel><div className="filter-bar"><Input allowClear prefix={<SearchOutlined />} placeholder="用户名或资源 ID" className="w-56" onChange={(event) => { setFilters({ ...filters, keyword: event.target.value }); setPage(1) }} /><Select allowClear showSearch className="w-56" placeholder="操作类型" options={['LOGIN', 'LOGOUT', 'PASSWORD_CHANGE', 'TASK_CREATE', 'TASK_START', 'TASK_CANCEL', 'TASK_DELETE', 'VULN_TRIAGE', 'AI_ANALYZE', 'GIT_CONFIG_CREATE', 'GIT_CONFIG_UPDATE', 'GIT_CONFIG_DELETE', 'GIT_CONFIG_TEST', 'INTEGRATION_UPDATE', 'INTEGRATION_TEST', 'USER_CREATE', 'USER_UPDATE', 'USER_RESET_PASSWORD', 'DEPARTMENT_CREATE', 'DEPARTMENT_UPDATE', 'DEPARTMENT_DELETE', 'ROLE_CREATE', 'ROLE_UPDATE'].map((value) => ({ value, label: value }))} onChange={(value) => { setFilters({ ...filters, action: value ?? '' }); setPage(1) }} /><Select allowClear className="w-40" placeholder="资源类型" options={['auth', 'task', 'task_vulnerability', 'ai_analysis', 'git_config', 'integration', 'user', 'department', 'role'].map((value) => ({ value, label: value }))} onChange={(value) => { setFilters({ ...filters, resource: value ?? '' }); setPage(1) }} /><DatePicker.RangePicker onChange={(value) => setDates(value as [Dayjs | null, Dayjs | null] | null)} presets={[{ label: '今天', value: [dayjs().startOf('day'), dayjs().endOf('day')] }, { label: '近 7 天', value: [dayjs().subtract(6, 'day'), dayjs()] }]} /><Button icon={<SearchOutlined />} onClick={() => query.refetch()}>查询</Button></div><QueryState loading={query.isLoading} error={query.error}><Table<AuditLog> rowKey="id" dataSource={query.data?.items ?? []} scroll={{ x: 1050 }} pagination={{ current: page, pageSize, total: query.data?.total ?? 0, showSizeChanger: true, showTotal: (total) => `共 ${total} 条审计记录`, onChange: (next, size) => { setPage(next); setPageSize(size) } }} columns={[{ title: '时间', dataIndex: 'created_at', width: 180, render: formatTime }, { title: '操作人', dataIndex: 'username', width: 130 }, { title: '操作', dataIndex: 'action', width: 190, render: (value) => <Tag color="blue">{value}</Tag> }, { title: '资源', width: 190, render: (_, row) => <span className="font-mono-code text-xs">{row.resource}{row.resource_id && ` / ${row.resource_id}`}</span> }, { title: '来源 IP', dataIndex: 'ip_address', width: 130 }, { title: '详情', render: (_, row) => <Button type="link" onClick={() => modal.info({ title: `${row.action} · ${formatTime(row.created_at)}`, width: 680, content: <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded bg-slate-50 p-3 text-xs">{JSON.stringify(row.detail_json, null, 2)}</pre>, okText: '关闭' })}>查看详情</Button> }]} /></QueryState></Panel></>
}
