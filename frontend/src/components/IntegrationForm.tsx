import { useState } from 'react'
import { Alert, Form, Input, InputNumber, Switch } from 'antd'
import type { Integration } from '@/types'

type IntegrationFormProps = {
  item: Integration
  secretLabel: string
  onFinish: (values: Record<string, unknown>) => void
}

export default function IntegrationForm({ item, secretLabel, onFinish }: IntegrationFormProps) {
  const [form] = Form.useForm()
  const [enabled, setEnabled] = useState(item.enabled)
  const [applyVulnerability, setApplyVulnerability] = useState(item.config_json.apply_vulnerability ?? true)
  const [applyAI, setApplyAI] = useState(item.config_json.apply_ai ?? true)
  const provider = item.provider_key
  const initialValues = {
    enabled: item.enabled,
    config_json: {
      ...item.config_json,
      apply_vulnerability: item.config_json.apply_vulnerability ?? true,
      apply_ai: item.config_json.apply_ai ?? true,
    },
    secret: '',
  }

  return <Form id="integration-editor-form" form={form} layout="vertical" initialValues={initialValues} onFinish={onFinish}>
    <Form.Item name="enabled" label={provider === 'proxy' ? '启用全局代理' : '启用此集成'} valuePropName="checked"><Switch checked={enabled} onChange={setEnabled} /></Form.Item>
    {provider === 'proxy' ? <>
      <Form.Item name={['config_json', 'proxy_url']} label="代理地址" rules={[{ required: enabled, message: '请输入代理地址' }, { pattern: /^(https?|socks5):\/\//, message: '支持 http://、https:// 或 socks5:// 地址' }]} extra="仅填写代理服务地址；账号密码请使用下方独立字段，不要内嵌在 URL 中。"><Input placeholder="http://127.0.0.1:8080" /></Form.Item>
      <div className="grid gap-4 sm:grid-cols-2">
        <Form.Item name={['config_json', 'proxy_username']} label="代理账号（可选）"><Input autoComplete="off" placeholder="无需认证时留空" /></Form.Item>
        <Form.Item name="secret" label="代理密码（可选）" extra="留空保留已保存密码；清除账号会同时清除密码。"><Input.Password autoComplete="new-password" placeholder={item.has_secret ? '已保存，留空不修改' : '请输入代理密码'} /></Form.Item>
      </div>
      <Form.Item label="应用范围" required>
        <div className="proxy-scope-options">
          <div><div><div className="font-medium">漏洞情报</div><div className="text-xs text-slate-500">OSV、GitHub Advisory 和 Snyk 请求</div></div><Form.Item name={['config_json', 'apply_vulnerability']} valuePropName="checked" noStyle><Switch checked={applyVulnerability} onChange={setApplyVulnerability} aria-label="代理漏洞情报请求" /></Form.Item></div>
          <div><div><div className="font-medium">AI Agent</div><div className="text-xs text-slate-500">漏洞研判、任务摘要和 Maven AI 补全请求</div></div><Form.Item name={['config_json', 'apply_ai']} valuePropName="checked" noStyle><Switch checked={applyAI} onChange={setApplyAI} aria-label="代理 AI 请求" /></Form.Item></div>
        </div>
      </Form.Item>
      {enabled && !applyVulnerability && !applyAI && <Alert className="mb-4" type="warning" showIcon message="至少选择一个应用范围" />}
      <Alert type="info" showIcon message="代理在服务端生效" description="保存后，扫描、在线漏洞查询、AI 分析和对应连接测试都会按应用范围使用此代理；代理密码不会回显。" />
    </> : <>
      <Form.Item name={['config_json', 'base_url']} label="API Endpoint" rules={[{ required: enabled, message: '请输入 API Endpoint' }, { pattern: /^https?:\/\//, message: '仅支持 HTTP(S) 地址' }]} extra={provider === 'llm' ? 'OpenAI 兼容 API 根路径，例如 https://api.openai.com/v1；后端将请求 /chat/completions。' : undefined}><Input placeholder="https://" /></Form.Item>
      {provider === 'snyk' && <Form.Item name={['config_json', 'org_id']} label="组织 ID" rules={[{ required: enabled, message: '启用 Snyk 时必须填写组织 ID' }]}><Input /></Form.Item>}
      {provider === 'llm' && <Form.Item name={['config_json', 'model_name']} label="模型名称" rules={[{ required: enabled, message: '请输入支持 Tool Calling 的模型名称' }]}><Input placeholder="例如：gpt-4o-mini" /></Form.Item>}
      {provider !== 'osv' && <Form.Item name="secret" label={secretLabel} extra="留空保留已保存凭证；密钥不会回显，也不会写入操作日志。"><Input.Password autoComplete="new-password" placeholder={item.has_secret ? '已保存，留空不修改' : '请输入密钥'} /></Form.Item>}
      <Form.Item name={['config_json', 'timeout_sec']} label="请求超时（秒）" rules={[{ required: true }]}><InputNumber min={1} max={300} className="w-full" /></Form.Item>
      <Alert type="info" showIcon message="连接测试使用当前已保存配置" description="请先保存，再测试连接；测试会遵循全局代理的应用范围。Snyk 和 LLM 测试需要有效凭证；OSV 测试会查询 lodash@4.17.20。" />
    </>}
  </Form>
}
