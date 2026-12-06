import { useState } from 'react'
import { Button, Card, Drawer, Tag, message } from 'antd'
import { ApiOutlined, CheckCircleOutlined, GlobalOutlined, RobotOutlined, SettingOutlined } from '@ant-design/icons'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import { api, errorMessage } from '@/lib/api'
import { QueryState } from '@/components/common'
import WorkspaceHeader from '@/components/WorkspaceHeader'
import IntegrationForm from '@/components/IntegrationForm'
import type { Integration } from '@/types'

const metadata = {
  osv: { name: 'OSV.dev', description: '开源漏洞批量查询与完整公告详情，支持五大生态。', secret: '无需密钥' },
  ghsa: { name: 'GitHub Advisory', description: 'GitHub 全球安全公告，提供 CVE / GHSA 别名与修复范围。', secret: 'GitHub Token（可选，建议配置）' },
  snyk: { name: 'Snyk', description: '按 PURL 获取 Snyk 漏洞情报；自动扫描仅查询直接依赖。', secret: 'Snyk API Token' },
  llm: { name: 'AI Agent · OpenAI 兼容模型', description: '通过 Tool Calling 调用受限只读工具，输出结构化初筛报告。', secret: 'LLM API Key' },
  proxy: { name: '全局网络代理', description: '统一代理漏洞情报和 AI 请求，可按请求类型独立启用。', secret: '代理密码（可选）' },
}

export default function IntegrationPage() {
  const [editing, setEditing] = useState<Integration | null>(null)
  const [category, setCategory] = useState('ALL')
  const navigate = useNavigate()
  const provider = editing?.provider_key ?? 'osv'
  const queryClient = useQueryClient()
  const [messageApi, contextHolder] = message.useMessage()
  const query = useQuery({ queryKey: ['integrations', 'manage'], queryFn: () => api<Integration[]>({ url: '/integrations' }) })
  const save = useMutation({
    mutationFn: ({ provider: key, values }: { provider: string; values: Record<string, unknown> }) => api({ method: 'PUT', url: `/integrations/${key}`, data: values }),
    onSuccess: () => { messageApi.success('集成配置已安全保存'); queryClient.invalidateQueries({ queryKey: ['integrations'] }); setEditing(null) },
    onError: (error) => messageApi.error(errorMessage(error)),
  })
  const test = useMutation({
    mutationFn: (key: string) => api<{ success: boolean; duration_ms: number; proxy_used?: boolean }>({ method: 'POST', url: `/integrations/${key}/test`, timeout: 0 }),
    onSuccess: (result) => messageApi.success(`连接测试成功，耗时 ${result.duration_ms} ms${result.proxy_used ? '，已通过全局代理访问' : ''}`),
    onError: (error) => messageApi.error(errorMessage(error)),
  })
  const items = query.data ?? []
  const filtered = items.filter((item) => category === 'ALL' || category === 'VULN' && ['osv', 'ghsa', 'snyk'].includes(item.provider_key) || category === 'AI' && item.provider_key === 'llm' || category === 'PROXY' && item.provider_key === 'proxy')

  return <>{contextHolder}
    <WorkspaceHeader title="凭证与外部情报源" description="统一管理 Git 仓库凭证、漏洞数据库及 AI 大模型密钥。" tabs={[{ key: 'git', label: 'Git 仓库凭证' }, { key: 'integrations', label: '情报源与 AI 集成' }]} value="integrations" onChange={(key) => { if (key === 'git') navigate('/git-configs') }} />
    <div className="integration-category-bar">
      <div className="toolbar-pills">{[
        { key: 'ALL', label: `全部集成 (${items.length})` },
        { key: 'VULN', label: '漏洞情报源' },
        { key: 'AI', label: 'AI 大模型' },
        { key: 'PROXY', label: '网络代理' },
      ].map((item) => <Button key={item.key} type={category === item.key ? 'primary' : 'text'} size="small" onClick={() => setCategory(item.key)}>{item.label}</Button>)}</div>
      <span className="text-xs text-slate-500">点击“配置”在侧边抽屉中编辑，密钥不会回显。</span>
    </div>
    <QueryState loading={query.isLoading} error={query.error}>
      <div className="integration-grid-v2">{filtered.map((item) => {
        const meta = metadata[item.provider_key]
        const isProxy = item.provider_key === 'proxy'
        return <Card key={item.provider_key} className={`integration-compact-card ${isProxy ? 'proxy-card' : ''}`}>
          <div className="integration-card-head"><span className="flex items-center gap-2">{isProxy ? <GlobalOutlined /> : item.provider_key === 'llm' ? <RobotOutlined /> : <ApiOutlined />}<strong>{meta.name}</strong></span><Tag color={item.enabled ? 'success' : 'default'}>{item.enabled ? '已启用' : '未启用'}</Tag></div>
          <p className="integration-card-description">{meta.description}</p>
          <div className="integration-url-v2">{isProxy ? item.config_json.proxy_url || '尚未配置代理地址' : item.config_json.base_url || '未配置 Endpoint'}{item.provider_key === 'llm' && <div className="mt-1">模型：{item.config_json.model_name || '未配置'}</div>}{item.provider_key === 'snyk' && <div className="mt-1">组织 ID：{item.config_json.org_id || '未配置'}</div>}</div>
          {isProxy && <div className="mt-3 flex flex-wrap gap-2"><Tag color={item.enabled && item.config_json.apply_vulnerability ? 'processing' : 'default'}>漏洞情报</Tag><Tag color={item.enabled && item.config_json.apply_ai ? 'processing' : 'default'}>AI Agent</Tag></div>}
          <div className="integration-card-footer"><Tag icon={item.has_secret ? <CheckCircleOutlined /> : undefined} color={item.has_secret ? 'success' : 'default'}>{item.has_secret ? '凭证已配置' : meta.secret}</Tag><div className="inline-flex">{!isProxy && <Button size="small" loading={test.isPending && test.variables === item.provider_key} onClick={() => test.mutate(item.provider_key)}>测试连接</Button>}<Button size="small" type="primary" ghost icon={<SettingOutlined />} onClick={() => setEditing(item)}>配置</Button></div></div>
        </Card>
      })}</div>
    </QueryState>
    <Drawer title={`配置 ${metadata[provider].name}`} width={Math.min(640, window.innerWidth)} open={!!editing} onClose={() => setEditing(null)} destroyOnHidden footer={<div className="flex justify-end gap-2"><Button onClick={() => setEditing(null)}>取消</Button><Button type="primary" htmlType="submit" form="integration-editor-form" loading={save.isPending}>保存配置</Button></div>}>
      {editing && <IntegrationForm key={editing.provider_key} item={editing} secretLabel={metadata[provider].secret} onFinish={(values) => save.mutate({ provider, values })} />}
    </Drawer>
  </>
}
