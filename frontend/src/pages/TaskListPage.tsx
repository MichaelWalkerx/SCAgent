import { useState } from 'react'
import { App as AntdApp, Button, Input, Progress, Select, Space, Table, Tag, Tooltip } from 'antd'
import { DeleteOutlined, ExclamationCircleOutlined, FileZipOutlined, BranchesOutlined, GithubOutlined, PlusOutlined, RedoOutlined, SearchOutlined, StopOutlined } from '@ant-design/icons'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import { api, errorMessage } from '@/lib/api'
import { ecosystemNames, formatTime, runningStatuses } from '@/lib/constants'
import { PageHeading, Panel, Permission, QueryState, StatusTag } from '@/components/common'
import type { Department, Page, ScanTask } from '@/types'

export default function TaskListPage() {
  const { message, modal } = AntdApp.useApp()
  const [filters, setFilters] = useState({ keyword: '', source_type: '', status: '', dept_id: undefined as number | undefined })
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: ['tasks', filters, page, pageSize], queryFn: () => api<Page<ScanTask>>({ url: '/tasks', params: { ...filters, page, page_size: pageSize } }), placeholderData: keepPreviousData, refetchInterval: (result) => result.state.data?.items.some((task) => runningStatuses.includes(task.status)) ? 5000 : false })
  const departments = useQuery({ queryKey: ['departments'], queryFn: () => api<Department[]>({ url: '/departments/tree' }) })
  const control = useMutation({ mutationFn: ({ action, id }: { action: string; id: number }) => api({ method: action === 'delete' ? 'DELETE' : 'POST', url: action === 'delete' ? `/tasks/${id}` : `/tasks/${id}/${action}` }), onSuccess: (_, { action }) => { message.success(action === 'start' ? '任务已进入扫描队列' : action === 'cancel' ? '任务已取消' : '任务已删除'); queryClient.invalidateQueries({ queryKey: ['tasks'] }); queryClient.invalidateQueries({ queryKey: ['dashboard'] }) }, onError: (error) => message.error(errorMessage(error)) })
  const flatten = (nodes: Department[], depth = 0): Array<{ value: number; label: string }> => nodes.flatMap((node) => [{ value: node.id, label: `${'　'.repeat(depth)}${node.name}` }, ...flatten(node.children ?? [], depth + 1)])
  const action = (task: ScanTask, operation: string) => {
    if (operation === 'delete') modal.confirm({ title: '删除扫描任务？', content: `将删除 ${task.task_no} 及其扫描结果，此操作不可撤销。`, okButtonProps: { danger: true }, okText: '确认删除', cancelText: '取消', onOk: () => control.mutateAsync({ action: operation, id: task.id }) })
    else if (operation === 'start') modal.confirm({ title: '重新执行扫描？', content: '系统将重新解析当前源码包或 Git 分支的最新内容；本次结果以新记录的 Commit 为准。', okText: '开始扫描', cancelText: '取消', onOk: () => control.mutateAsync({ action: operation, id: task.id }) })
    else control.mutate({ action: operation, id: task.id })
  }
  return <>
    <PageHeading title="扫描任务中心" description="上传源码包或连接 Git 仓库，查看扫描进度与漏洞结果。" extra={<Permission code="task:create"><Button type="primary" icon={<PlusOutlined />} onClick={() => navigate('/tasks/create')}>新建扫描任务</Button></Permission>} />
    <Panel><div className="filter-bar"><Input allowClear prefix={<SearchOutlined />} placeholder="搜索任务名称或编号" value={filters.keyword} onChange={(event) => { setFilters({ ...filters, keyword: event.target.value }); setPage(1) }} onPressEnter={() => query.refetch()} className="w-64" /><Select allowClear placeholder="来源类型" className="w-36" options={[{ value: 'UPLOAD', label: '源码压缩包' }, { value: 'GIT', label: 'Git 仓库' }]} onChange={(value) => { setFilters({ ...filters, source_type: value ?? '' }); setPage(1) }} /><Select allowClear placeholder="任务状态" className="w-36" options={['QUEUED', 'PARSING', 'MATCHING', 'AI_ANALYZING', 'COMPLETED', 'FAILED', 'CANCELLED', 'PENDING'].map((value) => ({ value, label: value }))} onChange={(value) => { setFilters({ ...filters, status: value ?? '' }); setPage(1) }} /><Select allowClear showSearch optionFilterProp="label" placeholder="所属部门" className="w-44" options={flatten(departments.data ?? [])} onChange={(value) => { setFilters({ ...filters, dept_id: value }); setPage(1) }} /><Button icon={<SearchOutlined />} onClick={() => query.refetch()}>查询</Button></div>
      <QueryState loading={query.isLoading} error={query.error}><Table<ScanTask> className="task-table" rowKey="id" dataSource={query.data?.items ?? []} loading={query.isFetching && !query.isLoading} scroll={{ x: 1420 }} pagination={{ current: page, pageSize, total: query.data?.total ?? 0, showSizeChanger: true, showTotal: (total) => `共 ${total} 个任务`, onChange: (next, size) => { setPage(next); setPageSize(size) } }} columns={[
        { title: '任务', fixed: 'left', width: 300, render: (_, task) => {
          const isGit = task.source_type === 'GIT'
          const isGithub = isGit && (task.git_url ?? '').toLowerCase().includes('github.com')
          const sourceLabel = isGithub ? 'GitHub 仓库' : isGit ? 'Git 仓库' : '源码压缩包'
          const source = isGit ? `${task.git_url} · ${task.git_branch}` : task.upload_file_name
          return <Tooltip title={`${sourceLabel}：${source || '未记录来源详情'}`} placement="topLeft"><Button type="link" className="task-primary-link" onClick={() => navigate(`/tasks/${task.id}`)}><span className="task-primary-main"><span className="task-name">{task.name}</span><span className={`task-source-icon ${isGithub ? 'is-github' : isGit ? 'is-git' : 'is-upload'}`} aria-label={sourceLabel}>{isGithub ? <GithubOutlined /> : isGit ? <BranchesOutlined /> : <FileZipOutlined />}</span></span><span className="task-number">{task.task_no}</span></Button></Tooltip>
        } },
        { title: '语言生态', width: 150, render: (_, task) => {
          const labels = (Array.isArray(task.ecosystems) ? task.ecosystems : []).map((value) => ecosystemNames[value] ?? value)
          return <div className="task-ecosystems" title={labels.join('、')}>{labels.slice(0, 2).map((label) => <Tag key={label}>{label}</Tag>)}{labels.length > 2 && <Tag>+{labels.length - 2}</Tag>}</div>
        } },
        { title: '扫描状态', width: 160, render: (_, task) => <span className="task-status" title={task.error_message || undefined}><StatusTag value={task.status} />{runningStatuses.includes(task.status) && <Progress className="task-progress" percent={task.progress} size="small" />}{task.error_message && <ExclamationCircleOutlined className="task-error-icon" aria-label="扫描异常，请查看日志" />}</span> },
        { title: '漏洞统计', width: 290, render: (_, task) => {
          const unknown = Math.max(0, task.vuln_total - task.vuln_critical - task.vuln_high - task.vuln_medium - task.vuln_low)
          return <div className="risk-pills task-risk-pills"><span className="risk-critical">严重 {task.vuln_critical}</span><span className="risk-high">高危 {task.vuln_high}</span><span className="risk-medium">中危 {task.vuln_medium}</span><span className="risk-low">低危 {task.vuln_low}</span>{unknown > 0 && <span className="risk-unknown">未知 {unknown}</span>}</div>
        } },
        { title: '创建人 / 部门', width: 180, render: (_, task) => <div className="task-owner" title={`${task.creator_name} · ${task.department_name}`}><span>{task.creator_name}</span><span className="task-owner-separator">·</span><span className="task-department">{task.department_name}</span></div> },
        { title: '创建时间', dataIndex: 'created_at', width: 170, render: formatTime },
        { title: '操作', fixed: 'right', width: 180, render: (_, task) => <Space size={2} className="task-actions"><Button type="link" size="small" onClick={() => navigate(`/tasks/${task.id}`)}>结果</Button><Permission code="task:execute">{runningStatuses.includes(task.status) && task.status !== 'PENDING' ? <Button type="link" size="small" danger icon={<StopOutlined />} onClick={() => action(task, 'cancel')}>取消</Button> : <Button type="link" size="small" icon={<RedoOutlined />} onClick={() => action(task, 'start')}>扫描</Button>}</Permission><Permission code="task:delete"><Button type="text" size="small" danger aria-label={`删除 ${task.name}`} icon={<DeleteOutlined />} onClick={() => action(task, 'delete')} /></Permission></Space> },
      ]} /></QueryState></Panel>
  </>
}
