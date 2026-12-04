import { Alert, Button, Card, Empty, Result, Spin, Tag, Typography } from 'antd'
import { RobotOutlined } from '@ant-design/icons'
import type { ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Navigate, useLocation } from 'react-router'
import { useAuth } from '@/store/auth'
import { severityColors, severityNames, statusColors, statusNames, verdictColors, verdictNames } from '@/lib/constants'
import { errorMessage } from '@/lib/api'

export function Permission({ code, children }: { code: string; children: ReactNode }) {
  return useAuth((state) => state.permissions.includes(code)) ? children : null
}

export function AuthRoute({ permission, children }: { permission?: string; children: ReactNode }) {
  const { accessToken, permissions } = useAuth()
  const location = useLocation()
  if (!accessToken) return <Navigate to="/login" state={{ from: location.pathname }} replace />
  if (permission && !permissions.includes(permission)) return <Result status="403" title="无权访问" subTitle={`当前角色缺少 ${permission} 权限，请联系系统管理员。`} />
  return children
}

export function SeverityTag({ value }: { value: string }) {
  return <Tag color={severityColors[value] ?? severityColors.UNKNOWN}>{severityNames[value] ?? value}</Tag>
}
export function StatusTag({ value }: { value: string }) { return <Tag color={statusColors[value]}>{statusNames[value] ?? value}</Tag> }
export function VerdictTag({ value }: { value?: string }) { return value ? <Tag color={verdictColors[value]}>{verdictNames[value] ?? value}</Tag> : <Tag>未分析</Tag> }
export function CopyText({ children, text }: { children?: ReactNode; text: string }) {
  return <Typography.Text copyable={{ text: text || children?.toString() }} className="font-mono-code">{children || text || '—'}</Typography.Text>
}
export function PageHeading({ title, description, extra }: { title: string; description?: string; extra?: ReactNode }) {
  return <div className="mb-5 flex flex-wrap items-start justify-between gap-3"><div><h2 className="m-0 text-xl font-bold text-slate-900">{title}</h2>{description && <p className="mb-0 mt-1 text-sm text-slate-500">{description}</p>}</div><div className="flex flex-wrap gap-2">{extra}</div></div>
}
export function Panel({ children, className = '', title, extra }: { children: ReactNode; className?: string; title?: ReactNode; extra?: ReactNode }) {
  return <Card className={`border-slate-200 shadow-sm ${className}`} title={title} extra={extra} styles={{ body: { padding: 20 } }}>{children}</Card>
}
export function QueryState({ loading, error, empty, children, emptyText = '暂无数据' }: { loading?: boolean; error?: unknown; empty?: boolean; children: ReactNode; emptyText?: string }) {
  const queryClient = useQueryClient()
  if (loading) return <div className="flex min-h-48 flex-col items-center justify-center gap-3"><Spin /><span className="text-sm text-slate-500">正在加载真实数据…</span></div>
  if (error) return <Alert type="error" showIcon message="数据加载失败" description={errorMessage(error)} action={<Button onClick={() => queryClient.invalidateQueries()}>重新加载</Button>} />
  if (empty) return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={emptyText} className="py-12" />
  return children
}
export function AIPanel({ children, title = 'AI Agent 智能研判' }: { children: ReactNode; title?: string }) {
  return <section className="ai-panel"><h3 className="mb-3 mt-0 flex items-center gap-2 text-sm font-bold text-purple-950"><span className="ai-spark"><RobotOutlined /></span>{title}</h3>{children}</section>
}
