import { useEffect, useState } from 'react'
import { Alert, Button, Card, Form, Input, InputNumber, Modal, Switch, Tag, message } from 'antd'
import { ApiOutlined, CheckCircleOutlined, GlobalOutlined, RobotOutlined, SettingOutlined } from '@ant-design/icons'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, errorMessage } from '@/lib/api'
import { PageHeading, QueryState } from '@/components/common'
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
  const [form] = Form.useForm()
  const enabled = Form.useWatch('enabled', form)
  const applyVulnerability = Form.useWatch(['config_json', 'apply_vulnerability'], form)
  const applyAI = Form.useWatch(['config_json', 'apply_ai'], form)
  const provider = editing?.provider_key ?? 'osv'
  const queryClient = useQueryClient()
  const [messageApi, contextHolder] = message.useMessage()
  const query = useQuery({ queryKey: ['integrations', 'manage'], queryFn: () => api<Integration[]>({ url: '/integrations' }) })
  const save = useMutation({
    mutationFn: (values: Record<string, unknown>) => api({ method: 'PUT', url: `/integrations/${provider}`, data: values }),
    onSuccess: () => { messageApi.success('集成配置已安全保存'); queryClient.invalidateQueries({ queryKey: ['integrations'] }); setEditing(null) },
    onError: (error) => messageApi.error(errorMessage(error)),
  })
  const test = useMutation({
    mutationFn: (key: string) => api<{ success: boolean; duration_ms: number; proxy_used?: boolean }>({ method: 'POST', url: `/integrations/${key}/test`, timeout: 0 }),
    onSuccess: (result) => messageApi.success(`连接测试成功，耗时 ${result.duration_ms} ms${result.proxy_used ? '，已通过全局代理访问' : ''}`),
    onError: (error) => messageApi.error(errorMessage(error)),
  })
  useEffect(() => {
    if (editing) form.setFieldsValue({
      enabled: editing.enabled,
      config_json: {
        ...editing.config_json,
        apply_vulnerability: editing.config_json.apply_vulnerability ?? true,
        apply_ai: editing.config_json.apply_ai ?? true,
      },
      secret: '',
    })
  }, [editing, form])
  const proxy = query.data?.find((item) => item.provider_key === 'proxy')
  const providers = query.data?.filter((item) => item.provider_key !== 'proxy') ?? []

  return <>{contextHolder}
    <PageHeading title="漏洞情报与 AI 集成" description="集中管理情报源、AI 模型和出站代理；凭证使用 AES-256-GCM 加密存储。" />
    <QueryState loading={query.isLoading} error={query.error}>
      {proxy && <Card className="proxy-card" title={<span className="flex items-center gap-2"><GlobalOutlined />全局网络代理</span>} extra={<Tag color={proxy.enabled ? 'success' : 'default'}>{proxy.enabled ? '代理已启用' : '直连 / 系统代理'}</Tag>}>
        <div className="proxy-overview">
          <div className="min-w-0 flex-1">
            <p className="proxy-description">为服务端访问漏洞库和 AI 提供统一出口。未启用时保持原有网络行为，包括系统环境代理。</p>
            <div className="proxy-address">{proxy.config_json.proxy_url || '尚未配置代理地址'}</div>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <span className="text-xs text-slate-500">应用范围</span>
              <Tag color={proxy.enabled && proxy.config_json.apply_vulnerability ? 'processing' : 'default'}>漏洞情报</Tag>
              <Tag color={proxy.enabled && proxy.config_json.apply_ai ? 'processing' : 'default'}>AI Agent</Tag>
              {proxy.config_json.proxy_username && <Tag icon={<CheckCircleOutlined />} color="success">代理认证已配置</Tag>}
            </div>
          </div>
          <Button type="primary" ghost icon={<SettingOutlined />} onClick={() => setEditing(proxy)}>配置代理</Button>
        </div>
      </Card>}
      <div className="integration-grid">{providers.map((item) => {
        const meta = metadata[item.provider_key]
        return <Card key={item.provider_key} className="integration-card" title={<span className="flex items-center gap-2">{item.provider_key === 'llm' ? <RobotOutlined /> : <ApiOutlined />}{meta.name}</span>} extra={<Tag color={item.enabled ? 'success' : 'default'}>{item.enabled ? '已启用' : '未启用'}</Tag>}>
          <p className="min-h-10 text-sm text-slate-500">{meta.description}</p>
          <div className="mb-3 break-all rounded bg-slate-50 p-3 font-mono-code text-xs text-slate-600">
            {item.config_json.base_url || '未配置 Endpoint'}
            {item.provider_key === 'llm' && <div className="mt-1">模型：{item.config_json.model_name || '未配置'}</div>}
            {item.provider_key === 'snyk' && <div className="mt-1">组织 ID：{item.config_json.org_id || '未配置'}</div>}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Tag icon={item.has_secret ? <CheckCircleOutlined /> : undefined} color={item.has_secret ? 'success' : 'default'}>{item.has_secret ? '凭证已配置' : meta.secret}</Tag>
            <div><Button loading={test.isPending && test.variables === item.provider_key} onClick={() => test.mutate(item.provider_key)}>测试连接</Button><Button type="primary" ghost icon={<SettingOutlined />} onClick={() => setEditing(item)}>配置</Button></div>
          </div>
        </Card>
      })}</div>
    </QueryState>
    <Modal title={`配置 ${metadata[provider].name}`} open={!!editing} onCancel={() => setEditing(null)} onOk={() => form.submit()} okText="保存配置" cancelText="取消" confirmLoading={save.isPending} destroyOnHidden width={600}>
      <Form form={form} layout="vertical" onFinish={(values) => save.mutate(values)}>
        <Form.Item name="enabled" label={provider === 'proxy' ? '启用全局代理' : '启用此集成'} valuePropName="checked"><Switch /></Form.Item>
        {provider === 'proxy' ? <>
          <Form.Item name={['config_json', 'proxy_url']} label="代理地址" rules={[{ required: enabled, message: '请输入代理地址' }, { pattern: /^(https?|socks5):\/\//, message: '支持 http://、https:// 或 socks5:// 地址' }]} extra="仅填写代理服务地址；账号密码请使用下方独立字段，不要内嵌在 URL 中。"><Input placeholder="http://127.0.0.1:8080" /></Form.Item>
          <div className="grid gap-4 sm:grid-cols-2">
            <Form.Item name={['config_json', 'proxy_username']} label="代理账号（可选）"><Input autoComplete="off" placeholder="无需认证时留空" /></Form.Item>
            <Form.Item name="secret" label="代理密码（可选）" extra="留空保留已保存密码；清除账号会同时清除密码。"><Input.Password autoComplete="new-password" placeholder={editing?.has_secret ? '已保存，留空不修改' : '请输入代理密码'} /></Form.Item>
          </div>
          <Form.Item label="应用范围" required>
            <div className="proxy-scope-options">
              <div><div><div className="font-medium">漏洞情报</div><div className="text-xs text-slate-500">OSV、GitHub Advisory 和 Snyk 请求</div></div><Form.Item name={['config_json', 'apply_vulnerability']} valuePropName="checked" noStyle><Switch aria-label="代理漏洞情报请求" /></Form.Item></div>
              <div><div><div className="font-medium">AI Agent</div><div className="text-xs text-slate-500">漏洞研判、任务摘要和 Maven AI 补全请求</div></div><Form.Item name={['config_json', 'apply_ai']} valuePropName="checked" noStyle><Switch aria-label="代理 AI 请求" /></Form.Item></div>
            </div>
          </Form.Item>
          {enabled && !applyVulnerability && !applyAI && <Alert className="mb-4" type="warning" showIcon message="至少选择一个应用范围" />}
          <Alert type="info" showIcon message="代理在服务端生效" description="保存后，扫描、在线漏洞查询、AI 分析和对应连接测试都会按应用范围使用此代理；代理密码不会回显。" />
        </> : <>
          <Form.Item name={['config_json', 'base_url']} label="API Endpoint" rules={[{ required: enabled, message: '请输入 API Endpoint' }, { pattern: /^https?:\/\//, message: '仅支持 HTTP(S) 地址' }]} extra={provider === 'llm' ? 'OpenAI 兼容 API 根路径，例如 https://api.openai.com/v1；后端将请求 /chat/completions。' : undefined}><Input placeholder="https://" /></Form.Item>
          {provider === 'snyk' && <Form.Item name={['config_json', 'org_id']} label="Snyk 组织 ID" rules={[{ required: enabled, message: '启用 Snyk 时必须填写组织 ID' }]}><Input /></Form.Item>}
          {provider === 'llm' && <Form.Item name={['config_json', 'model_name']} label="模型名称" rules={[{ required: enabled, message: '请输入支持 Tool Calling 的模型名称' }]}><Input placeholder="例如：gpt-4o-mini" /></Form.Item>}
          {provider !== 'osv' && <Form.Item name="secret" label={metadata[provider].secret} extra="留空保留已保存凭证；密钥不会回显，也不会写入操作日志。"><Input.Password autoComplete="new-password" placeholder={editing?.has_secret ? '已保存，留空不修改' : '请输入密钥'} /></Form.Item>}
          <Form.Item name={['config_json', 'timeout_sec']} label="请求超时（秒）" rules={[{ required: true }]}><InputNumber min={1} max={300} className="w-full" /></Form.Item>
          <Alert type="info" showIcon message="连接测试使用当前已保存配置" description="请先保存，再测试连接；测试会遵循全局代理的应用范围。Snyk 和 LLM 测试需要有效凭证；OSV 测试会查询 lodash@4.17.20。" />
        </>}
      </Form>
    </Modal>
  </>
}
