import { useState } from 'react'
import { Alert, App as AntdApp, Button, Input, Progress, Select, Table, Tabs, Tag } from 'antd'
import { DownloadOutlined, FileExcelOutlined, FilePdfOutlined, FileTextOutlined, RedoOutlined, RobotOutlined, SearchOutlined, StopOutlined } from '@ant-design/icons'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Navigate, useNavigate, useParams, useSearchParams } from 'react-router'
import { api, downloadSBOM, downloadTaskReport, errorMessage } from '@/lib/api'
import { duration, ecosystemNames, formatTime, runningStatuses, triageNames } from '@/lib/constants'
import { AIPanel, CopyText, PageHeading, Panel, Permission, QueryState, SeverityTag, StatusTag, VerdictTag } from '@/components/common'
import { useTaskSSE } from '@/hooks/useTaskSSE'
import VulnerabilityDrawer from '@/components/VulnerabilityDrawer'
import TaskComponents from '@/components/TaskComponents'
import AIResult from '@/components/AIResult'
import type { AIAnalysis, AnalysisResult, Page, ScanTask, ScanTask as Task, TaskLog, TaskVulnerability } from '@/types'

export default function TaskDetailPage() {
  const id = Number(useParams().id)
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const [selectedVulnerability, setSelectedVulnerability] = useState<number>()
  const { message } = AntdApp.useApp()
  const queryClient = useQueryClient()
  const taskQuery = useQuery({ queryKey: ['task', id], queryFn: () => api<Task>({ url: `/tasks/${id}` }), enabled: Number.isInteger(id) && id > 0 })
  const { task, message: liveMessage, connected } = useTaskSSE(taskQuery.data)
  const control = useMutation({ mutationFn: (action: string) => api({ method: 'POST', url: `/tasks/${id}/${action}` }), onSuccess: (_, action) => { message.success(action === 'cancel' ? '任务已取消' : '任务已重新进入队列'); queryClient.invalidateQueries({ queryKey: ['task', id] }) }, onError: (error) => message.error(errorMessage(error)) })
  const sbom = useMutation({ mutationFn: () => downloadSBOM(id, task?.task_no ?? `task-${id}`), onError: (error) => message.error(errorMessage(error)) })
  const report = useMutation({ mutationFn: (format: 'excel' | 'pdf') => downloadTaskReport(id, task?.task_no ?? `task-${id}`, format), onSuccess: () => message.success('商业报告已导出'), onError: (error) => message.error(errorMessage(error)) })
  if (!Number.isInteger(id) || id < 1) {
    message.error('无效的任务 ID')
    return <Navigate to="/tasks" replace />
  }
  return <>
    <PageHeading title={task?.name ?? '任务扫描结果'} description={task?.task_no} extra={<>
      <Button onClick={() => navigate('/tasks')}>返回任务中心</Button>
      <Permission code="sbom:export"><>
        <Button icon={<DownloadOutlined />} loading={sbom.isPending} disabled={!task?.sbom_cyclonedx} onClick={() => sbom.mutate()}>CycloneDX SBOM</Button>
        <Button icon={<FileExcelOutlined />} disabled={task?.status !== 'COMPLETED'} loading={report.isPending && report.variables === 'excel'} onClick={() => report.mutate('excel')}>Excel 报告</Button>
        <Button icon={<FilePdfOutlined />} disabled={task?.status !== 'COMPLETED'} loading={report.isPending && report.variables === 'pdf'} onClick={() => report.mutate('pdf')}>PDF 报告</Button>
      </></Permission>
      <Permission code="task:execute">{task && runningStatuses.includes(task.status) && task.status !== 'PENDING' ? <Button danger icon={<StopOutlined />} onClick={() => control.mutate('cancel')}>取消扫描</Button> : <Button icon={<RedoOutlined />} onClick={() => control.mutate('start')}>重新扫描</Button>}</Permission>
    </>} />
    <QueryState loading={taskQuery.isLoading} error={taskQuery.error}>{task && <>
      <Panel className="mb-5">
        <div className="flex flex-wrap items-center gap-3"><StatusTag value={task.status} /><Tag color={task.source_type === 'GIT' ? 'purple' : 'blue'}>{task.source_type === 'GIT' ? 'Git 仓库' : '源码／制品'}</Tag>{task.enable_ai_triage && <Tag color="purple">AI 自动初筛已开启</Tag>}<span className="ml-auto text-xs text-slate-400">{task.creator_name} · {task.department_name} · {formatTime(task.created_at)}</span></div>
        <div className="mt-3 break-all text-sm text-slate-600">{task.source_type === 'GIT' ? <><span>{task.git_url}</span><Tag className="ml-2">{task.git_branch}</Tag>{task.git_commit_sha && <CopyText text={task.git_commit_sha}>{task.git_commit_sha.slice(0, 12)}</CopyText>}</> : <><span>{task.upload_file_name}</span><div className="mt-1 text-xs text-slate-400">SHA256：<CopyText text={task.upload_file_sha256} /></div></>}</div>
        {runningStatuses.includes(task.status) && <div className="live-progress"><div className="mb-2 flex items-center justify-between"><span className="text-sm font-medium">{connected ? '● 实时扫描进行中' : '正在连接实时进度…'}</span><span className="text-xs text-slate-500">{liveMessage || '等待 Worker 处理'}</span></div><Progress percent={task.progress} status="active" /></div>}
        {task.error_message && <Alert className="mt-4" type={task.status === 'CANCELLED' ? 'warning' : 'error'} showIcon message={task.status === 'CANCELLED' ? '任务已停止' : '扫描未完成'} description={task.error_message} />}
        <div className="mt-5 grid grid-cols-2 gap-4 md:grid-cols-6">{[{ label: '开源组件', value: task.component_count }, { label: '漏洞命中', value: task.vuln_total }, { label: '严重', value: task.vuln_critical }, { label: '高危', value: task.vuln_high }, { label: '中 / 低危', value: `${task.vuln_medium} / ${task.vuln_low}` }, { label: '执行耗时', value: duration(task.started_at, task.finished_at) }].map((item) => <div key={item.label} className="task-metric"><span>{item.label}</span><strong>{item.value}</strong></div>)}</div>
      </Panel>
      <Panel><Tabs activeKey={searchParams.get('tab') ?? 'vulnerabilities'} onChange={(tab) => setSearchParams({ tab })} items={[
        { key: 'vulnerabilities', label: `漏洞风险 (${task.vuln_total})`, children: <VulnerabilitiesTab taskId={id} onSelect={setSelectedVulnerability} /> },
        { key: 'components', label: `组件与依赖树 (${task.component_count})`, children: <TaskComponents taskId={id} /> },
        { key: 'ai', label: 'AI 安全评估报告', children: <AIReportsTab task={task} onSelect={setSelectedVulnerability} /> },
        { key: 'logs', label: '执行日志', children: <TaskLogs task={task} /> },
      ]} /></Panel>
    </>}</QueryState>
    <VulnerabilityDrawer id={selectedVulnerability} onClose={() => setSelectedVulnerability(undefined)} />
  </>
}

function overdueDays(hit: TaskVulnerability) {
  if (!hit.due_date || ['FIXED', 'FALSE_POSITIVE'].includes(hit.triage_status)) return 0
  const milliseconds = Date.now() - new Date(hit.due_date).getTime()
  return milliseconds > 0 ? Math.ceil(milliseconds / 86400000) : 0
}

function VulnerabilitiesTab({ taskId, onSelect }: { taskId: number; onSelect: (id: number) => void }) {
  const [filters, setFilters] = useState({ severity: [] as string[], triage_status: '', provider: '', ecosystem: '', keyword: '' })
  const [page, setPage] = useState(1)
  const query = useQuery({ queryKey: ['vulnerabilities', taskId, filters, page], queryFn: () => api<Page<TaskVulnerability>>({ url: `/tasks/${taskId}/vulnerabilities`, params: { ...filters, severity: filters.severity.join(','), page, page_size: 20 } }), placeholderData: keepPreviousData })
  const update = (key: string, value: unknown) => { setFilters((current) => ({ ...current, [key]: value ?? '' })); setPage(1) }
  return <>
    <div className="filter-bar"><Select mode="multiple" maxTagCount={1} allowClear className="w-44" placeholder="严重等级" options={['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'].map((value) => ({ value, label: <SeverityTag value={value} /> }))} onChange={(value) => update('severity', value)} /><Select allowClear className="w-36" placeholder="处置状态" options={Object.entries(triageNames).map(([value, label]) => ({ value, label }))} onChange={(value) => update('triage_status', value)} /><Select allowClear className="w-32" placeholder="情报来源" options={['osv', 'ghsa', 'snyk'].map((value) => ({ value, label: value.toUpperCase() }))} onChange={(value) => update('provider', value)} /><Select allowClear className="w-32" placeholder="语言生态" options={['java', 'python', 'php', 'go', 'npm'].map((value) => ({ value, label: ecosystemNames[value] }))} onChange={(value) => update('ecosystem', value)} /><Input allowClear prefix={<SearchOutlined />} className="w-56" placeholder="CVE、漏洞标题或组件名" onChange={(event) => update('keyword', event.target.value)} /></div>
    <QueryState loading={query.isLoading} error={query.error} empty={query.data?.total === 0} emptyText="当前没有符合条件的漏洞命中"><Table<TaskVulnerability> rowKey="id" dataSource={query.data?.items ?? []} scroll={{ x: 1700 }} pagination={{ current: page, pageSize: 20, total: query.data?.total ?? 0, onChange: setPage, showTotal: (total) => `共 ${total} 项命中` }} columns={[
      { title: '漏洞编号', width: 210, render: (_, row) => <div><div className="flex flex-wrap items-center gap-1"><CopyText text={row.vulnerability.vuln_id} />{row.is_malware && <Tag color="red">供应链投毒</Tag>}</div><div className="mt-1 max-w-48 truncate text-xs text-slate-400" title={row.vulnerability.title}>{row.vulnerability.title}</div></div> },
      { title: '严重等级 / CVSS', width: 130, render: (_, row) => <><SeverityTag value={row.severity} /><span className="text-xs">{row.vulnerability.cvss_score ?? '—'}</span></> },
      { title: '受影响组件', width: 210, render: (_, row) => <div><div>{row.component.name}</div><div className="font-mono-code text-xs text-slate-400">{row.component.version} · {ecosystemNames[row.component.ecosystem] ?? row.component.ecosystem}</div></div> },
      { title: '修复版本', dataIndex: 'fixed_version', width: 130, render: (value) => <span className="font-medium text-emerald-600">{value || '查看公告'}</span> },
      { title: '情报源', dataIndex: 'matched_provider', width: 90, render: (value) => <Tag>{value}</Tag> },
      { title: 'AI Agent 研判', width: 170, render: (_, row) => <div><VerdictTag value={row.latest_ai?.risk_verdict} />{row.latest_ai?.cache_hit && <Tag color="success">缓存 · 0 Token</Tag>}</div> },
      { title: '整改人 / SLA', width: 180, render: (_, row) => { const overdue = overdueDays(row); return <div><div>{row.assignee_name || (row.assignee_id ? `用户 #${row.assignee_id}` : '未指派')}</div>{row.due_date && <div className={overdue ? 'text-xs font-semibold text-red-600' : 'text-xs text-slate-400'}>{formatTime(row.due_date)}{overdue > 0 && ` · 已逾期 ${overdue} 天`}</div>}</div> } },
      { title: '处置状态', dataIndex: 'triage_status', width: 100, render: (value) => <Tag color={value === 'OPEN' ? 'warning' : value === 'FALSE_POSITIVE' || value === 'FIXED' ? 'success' : 'default'}>{triageNames[value] ?? value}</Tag> },
      { title: '操作', fixed: 'right', width: 150, render: (_, row) => <div><Button type="link" icon={<RobotOutlined />} onClick={() => onSelect(row.id)}>详情 & AI</Button>{row.fix_pr_url && /^https?:\/\//.test(row.fix_pr_url) && <Button type="link" href={row.fix_pr_url} target="_blank">修复 PR</Button>}</div> },
    ]} /></QueryState>
  </>
}

function AIReportsTab({ task, onSelect }: { task: ScanTask; onSelect: (id: number) => void }) {
  const { message } = AntdApp.useApp()
  const queryClient = useQueryClient()
  const reports = useQuery({ queryKey: ['ai-analyses', task.id], queryFn: () => api<Page<AIAnalysis>>({ url: `/tasks/${task.id}/ai-analyses`, params: { page_size: 100 } }) })
  const generate = useMutation({ mutationFn: () => api<AnalysisResult>({ method: 'POST', url: `/tasks/${task.id}/ai-summary`, timeout: 0 }), onSuccess: () => { message.success('AI 全局安全摘要已生成'); queryClient.invalidateQueries({ queryKey: ['ai-analyses', task.id] }) }, onError: (error) => message.error(errorMessage(error)) })
  const summaries = reports.data?.items.filter((item) => item.analysis_type === 'TASK_SUMMARY') ?? []
  const triages = reports.data?.items.filter((item) => item.analysis_type === 'VULN_TRIAGE') ?? []
  return <>
    <div className="mb-4 flex flex-wrap items-center justify-between gap-3"><div><h3 className="m-0 text-sm font-semibold">全局安全评估与修复优先级</h3><p className="mb-0 mt-1 text-xs text-slate-500">以当前扫描的依赖和漏洞证据生成，不替代架构评审。</p></div><Permission code="ai:analyze"><Button type="primary" className="bg-purple-600" icon={<FileTextOutlined />} loading={generate.isPending} disabled={task.status !== 'COMPLETED'} onClick={() => generate.mutate()}>{summaries.length ? '重新生成全局总结' : '生成 AI 全局总结'}</Button></Permission></div>
    <QueryState loading={reports.isLoading} error={reports.error}>{summaries.length ? <AIPanel title="最新全局安全评估"><AIResult analysis={summaries[0]} /></AIPanel> : <AIPanel><AIResult /></AIPanel>}{triages.length > 0 && <div className="mt-5"><h4 className="text-sm font-semibold">漏洞研判历史</h4><Table rowKey="id" size="small" dataSource={triages} pagination={{ pageSize: 10 }} columns={[
      { title: '记录', dataIndex: 'id', render: (value) => `AI-${value}` }, { title: '研判结论', dataIndex: 'risk_verdict', render: (value) => <VerdictTag value={value} /> },
      { title: '置信度', dataIndex: 'confidence', render: (value) => `${Math.round(value * 100)}%` }, { title: '模型', dataIndex: 'model_name' },
      { title: 'Token / 缓存', render: (_, row) => row.cache_hit ? <Tag color="success">缓存命中 · 0 Token</Tag> : `${row.prompt_tokens} / ${row.completion_tokens}` },
      { title: '时间', dataIndex: 'created_at', render: formatTime }, { title: '操作', render: (_, row) => row.task_vulnerability_id ? <Button type="link" onClick={() => onSelect(row.task_vulnerability_id!)}>查看漏洞</Button> : '—' },
    ]} /></div>}</QueryState>
  </>
}

function TaskLogs({ task }: { task: Task }) {
  const [level, setLevel] = useState('')
  const query = useQuery({ queryKey: ['task-logs', task.id, level], queryFn: () => api<TaskLog[]>({ url: `/tasks/${task.id}/logs`, params: { level } }), refetchInterval: runningStatuses.includes(task.status) ? 4000 : false })
  return <><div className="mb-3 flex justify-between"><span className="text-xs text-slate-500">INGEST / PARSE / MATCH / AI 阶段持久化日志</span><Select allowClear size="small" className="w-32" placeholder="日志级别" options={['INFO', 'WARN', 'ERROR'].map((value) => ({ value, label: value }))} onChange={(value) => setLevel(value ?? '')} /></div><QueryState loading={query.isLoading} error={query.error} empty={!query.data?.length} emptyText="任务尚未产生执行日志"><div className="terminal-log" role="log" aria-live="polite">{query.data?.map((log) => <div key={log.id} className={`log-${log.level.toLowerCase()}`}><span className="text-slate-500">{formatTime(log.created_at)}</span><span className="log-stage">[{log.stage}]</span><span>[{log.level}]</span><span>{log.message}</span></div>)}</div></QueryState></>
}
