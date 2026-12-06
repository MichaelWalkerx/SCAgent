import { useState } from 'react'
import { App as AntdApp, Button, Card, Empty, Input, Tag } from 'antd'
import { BranchesOutlined, CheckCircleOutlined, DeleteOutlined, EditOutlined, GithubOutlined, GitlabOutlined, GlobalOutlined, KeyOutlined, LockOutlined, PlusOutlined, SearchOutlined } from '@ant-design/icons'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import { api, errorMessage } from '@/lib/api'
import { formatTime } from '@/lib/constants'
import { Permission, QueryState } from '@/components/common'
import WorkspaceHeader from '@/components/WorkspaceHeader'
import GitConfigModal from '@/components/GitConfigModal'
import type { GitConfig } from '@/types'

function platformOf(config: GitConfig) {
  const name = config.name.toLowerCase()
  if (name.includes('github')) return 'GitHub'
  if (name.includes('gitlab')) return 'GitLab'
  if (name.includes('gitee')) return 'Gitee'
  return '通用 Git'
}
function platformIcon(platform: string) {
  if (platform === 'GitHub') return <GithubOutlined />
  if (platform === 'GitLab') return <GitlabOutlined />
  if (platform === 'Gitee') return <GlobalOutlined />
  return <BranchesOutlined />
}

export default function GitConfigPage() {
  const { message, modal } = AntdApp.useApp()
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<GitConfig | null>(null)
  const [keyword, setKeyword] = useState('')
  const [platform, setPlatform] = useState('ALL')
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: ['git-configs'], queryFn: () => api<GitConfig[]>({ url: '/git-configs' }) })
  const remove = useMutation({ mutationFn: (id: number) => api({ method: 'DELETE', url: `/git-configs/${id}` }), onSuccess: () => { message.success('凭证已删除'); queryClient.invalidateQueries({ queryKey: ['git-configs'] }) }, onError: (error) => message.error(errorMessage(error)) })
  const configs = query.data ?? []
  const filtered = configs.filter((config) => {
    const matchesKeyword = !keyword || `${config.name}${config.username}`.toLowerCase().includes(keyword.toLowerCase())
    return matchesKeyword && (platform === 'ALL' || platformOf(config) === platform)
  })

  return <>
    <WorkspaceHeader title="凭证与外部情报源" description="统一管理 Git 仓库凭证、漏洞数据库及 AI 大模型密钥。" tabs={[{ key: 'git', label: 'Git 仓库凭证' }, { key: 'integrations', label: '情报源与 AI 集成' }]} value="git" onChange={(key) => { if (key === 'integrations') navigate('/settings/integrations') }} />
    <QueryState loading={query.isLoading} error={query.error}>
      <div className="stack-20">
        <div className="workspace-kpis">
          {[
            { label: '已配置 Git 凭证', value: configs.length, icon: <KeyOutlined />, className: 'blue' },
            { label: 'TLS 正常校验', value: configs.filter((item) => !item.skip_tls_verify).length, icon: <CheckCircleOutlined />, className: 'green' },
            { label: '加密凭证 / 无需密钥', value: `${configs.filter((item) => item.has_secret).length} / ${configs.filter((item) => !item.has_secret).length}`, icon: <LockOutlined />, className: 'purple' },
          ].map((item) => <Card key={item.label} className="workspace-kpi"><div><span>{item.label}</span><strong>{item.value}</strong></div><span className={`workspace-kpi-icon ${item.className}`}>{item.icon}</span></Card>)}
        </div>
        <Card className="workspace-toolbar" styles={{ body: { padding: 12 } }}>
          <Input allowClear prefix={<SearchOutlined />} value={keyword} onChange={(event) => setKeyword(event.target.value)} placeholder="搜索凭证名称或用户名" className="workspace-search" />
          <div className="toolbar-pills">{['ALL', 'GitLab', 'GitHub', 'Gitee'].map((value) => <Button key={value} size="small" type={platform === value ? 'primary' : 'text'} onClick={() => setPlatform(value)}>{value === 'ALL' ? '全部' : value}</Button>)}</div>
          <Permission code="git_config:write"><Button type="primary" icon={<PlusOutlined />} onClick={() => { setEditing(null); setOpen(true) }}>新建 Git 凭证</Button></Permission>
        </Card>
        {filtered.length ? <div className="git-card-grid">{filtered.map((config) => {
          const configPlatform = platformOf(config)
          return <Card key={config.id} className="git-config-card">
            <div className="git-card-head"><span className="git-platform-icon">{platformIcon(configPlatform)}</span><div className="min-w-0 flex-1"><h3 title={config.name}>{config.name}</h3><div className="mt-1 flex flex-wrap items-center gap-2"><Tag>{configPlatform}</Tag><Tag color={config.auth_type === 'SSH_KEY' ? 'purple' : 'blue'}>{config.auth_type}</Tag></div></div></div>
            <div className="git-card-facts"><div><span>用户名</span><strong>{config.username || '—'}</strong></div><div><span>密钥状态</span><strong>{config.has_secret ? '已加密保存' : '无需密钥'}</strong></div><div><span>TLS 校验</span><Tag color={config.skip_tls_verify ? 'warning' : 'success'}>{config.skip_tls_verify ? '已跳过' : '正常校验'}</Tag></div><div><span>创建时间</span><strong>{formatTime(config.created_at)}</strong></div></div>
            <div className="git-card-actions"><Permission code="git_config:write"><Button type="text" icon={<EditOutlined />} onClick={() => { setEditing(config); setOpen(true) }}>编辑</Button><Button type="text" danger icon={<DeleteOutlined />} onClick={() => modal.confirm({ title: '删除 Git 凭证？', content: '已被任务引用的凭证不能删除。', okText: '删除', okButtonProps: { danger: true }, cancelText: '取消', onOk: () => remove.mutateAsync(config.id) })}>删除</Button></Permission></div>
          </Card>
        })}</div> : <Card><Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="当前筛选条件下没有 Git 凭证" /></Card>}
      </div>
    </QueryState>
    <GitConfigModal open={open} config={editing} onClose={() => { setOpen(false); setEditing(null) }} />
  </>
}
