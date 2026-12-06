import { useState } from 'react'
import { Alert, App as AntdApp, Button, DatePicker, Drawer, Form, Input, Modal, Popconfirm, Select, Switch, Table, Tabs, Tag } from 'antd'
import { ApiOutlined, BellOutlined, DeleteOutlined, PlusOutlined, SendOutlined } from '@ant-design/icons'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, errorMessage } from '@/lib/api'
import { formatTime } from '@/lib/constants'
import { CopyText, PageHeading, Panel, QueryState } from '@/components/common'
import type { APIToken, Webhook } from '@/types'

type WebhookForm = { name: string; channel_type: string; url?: string; secret?: string; trigger_events: string[]; enabled: boolean }

export default function WebhookTokenPage() {
  const [webhookOpen, setWebhookOpen] = useState(false)
  const [editing, setEditing] = useState<Webhook | null>(null)
  const [tokenOpen, setTokenOpen] = useState(false)
  const [createdToken, setCreatedToken] = useState('')
  const [webhookForm] = Form.useForm<WebhookForm>()
  const [tokenForm] = Form.useForm()
  const { message } = AntdApp.useApp()
  const queryClient = useQueryClient()
  const webhooks = useQuery({ queryKey: ['webhooks'], queryFn: () => api<Webhook[]>({ url: '/webhooks' }) })
  const tokens = useQuery({ queryKey: ['api-tokens'], queryFn: () => api<APIToken[]>({ url: '/auth/tokens' }) })
  const invalidate = () => { queryClient.invalidateQueries({ queryKey: ['webhooks'] }); queryClient.invalidateQueries({ queryKey: ['api-tokens'] }) }
  const saveWebhook = useMutation({
    mutationFn: (values: WebhookForm) => api({ method: editing ? 'PUT' : 'POST', url: editing ? `/webhooks/${editing.id}` : '/webhooks', data: values }),
    onSuccess: () => { message.success('Webhook 配置已保存'); setWebhookOpen(false); setEditing(null); invalidate() },
    onError: (error) => message.error(errorMessage(error)),
  })
  const testWebhook = useMutation({ mutationFn: (id: number) => api({ method: 'POST', url: `/webhooks/${id}/test`, timeout: 0 }), onSuccess: () => message.success('测试消息已发送'), onError: (error) => message.error(errorMessage(error)) })
  const deleteWebhook = useMutation({ mutationFn: (id: number) => api({ method: 'DELETE', url: `/webhooks/${id}` }), onSuccess: () => { message.success('Webhook 已删除'); invalidate() }, onError: (error) => message.error(errorMessage(error)) })
  const createToken = useMutation({
    mutationFn: (values: { name: string; expires_at?: { toISOString: () => string } }) => api<{ token: string }>({ method: 'POST', url: '/auth/tokens', data: { name: values.name, expires_at: values.expires_at?.toISOString() } }),
    onSuccess: (result) => { setCreatedToken(result.token); setTokenOpen(false); tokenForm.resetFields(); invalidate() },
    onError: (error) => message.error(errorMessage(error)),
  })
  const revokeToken = useMutation({ mutationFn: (id: number) => api({ method: 'DELETE', url: `/auth/tokens/${id}` }), onSuccess: () => { message.success('个人访问令牌已吊销'); invalidate() }, onError: (error) => message.error(errorMessage(error)) })
  const openWebhook = (webhook?: Webhook) => {
    setEditing(webhook ?? null)
    webhookForm.setFieldsValue(webhook ? { name: webhook.name, channel_type: webhook.channel_type, url: '', secret: '', trigger_events: webhook.trigger_events, enabled: webhook.enabled } : { name: '', channel_type: 'FEISHU', url: '', secret: '', trigger_events: ['SCAN_COMPLETED', 'CRITICAL_REACHABLE'], enabled: true })
    setWebhookOpen(true)
  }
  return <>
    <PageHeading title="Webhook 告警与个人 API Token" description="配置扫描完成和严重可达漏洞通知，并为 CLI 或外部脚本创建仅明文显示一次的个人访问令牌。" />
    <Tabs items={[
      { key: 'webhooks', label: 'Webhook 告警', children: <Panel title={<span><BellOutlined /> 通知渠道</span>} extra={<Button type="primary" icon={<PlusOutlined />} onClick={() => openWebhook()}>新建 Webhook</Button>}><QueryState loading={webhooks.isLoading} error={webhooks.error} empty={!webhooks.data?.length} emptyText="尚未配置 Webhook"><Table rowKey="id" dataSource={webhooks.data ?? []} pagination={false} columns={[
        { title: '名称', dataIndex: 'name', render: (value, row) => <div><div className="font-medium">{value}</div><div className="text-xs text-slate-400">{row.url_preview}</div></div> },
        { title: '渠道', dataIndex: 'channel_type', render: (value) => <Tag>{value}</Tag> },
        { title: '触发事件', dataIndex: 'trigger_events', render: (values: string[]) => values.map((value) => <Tag key={value} color={value === 'CRITICAL_REACHABLE' ? 'red' : 'blue'}>{value === 'SCAN_COMPLETED' ? '扫描完成' : '严重且可达'}</Tag>) },
        { title: '状态', dataIndex: 'enabled', render: (value) => <Tag color={value ? 'success' : 'default'}>{value ? '已启用' : '已停用'}</Tag> },
        { title: '操作', render: (_, row) => <div className="flex flex-wrap"><Button size="small" icon={<SendOutlined />} loading={testWebhook.isPending && testWebhook.variables === row.id} onClick={() => testWebhook.mutate(row.id)}>测试</Button><Button size="small" onClick={() => openWebhook(row)}>编辑</Button><Popconfirm title="删除此 Webhook？" onConfirm={() => deleteWebhook.mutate(row.id)}><Button size="small" danger icon={<DeleteOutlined />} /></Popconfirm></div> },
      ]} /></QueryState></Panel> },
      { key: 'tokens', label: '个人 API Token', children: <Panel title={<span><ApiOutlined /> CLI 与外部集成凭证</span>} extra={<Button type="primary" icon={<PlusOutlined />} onClick={() => setTokenOpen(true)}>创建 Token</Button>}><Alert className="mb-4" type="info" showIcon message="令牌明文只在创建时显示一次；服务端仅保存 SHA-256 哈希。调用时使用 Authorization: Bearer sca_pat_..." /><Table rowKey="id" dataSource={tokens.data ?? []} loading={tokens.isLoading} pagination={false} columns={[
        { title: '名称', dataIndex: 'name' }, { title: '前缀', dataIndex: 'token_prefix', render: (value) => <CopyText text={value} /> },
        { title: '创建时间', dataIndex: 'created_at', render: formatTime }, { title: '过期时间', dataIndex: 'expires_at', render: (value) => value ? formatTime(value) : '永不过期' },
        { title: '最近使用', dataIndex: 'last_used_at', render: (value) => value ? formatTime(value) : '尚未使用' },
        { title: '状态', render: (_, row) => row.revoked_at ? <Tag>已吊销</Tag> : row.expires_at && new Date(row.expires_at) < new Date() ? <Tag color="red">已过期</Tag> : <Tag color="success">有效</Tag> },
        { title: '操作', render: (_, row) => !row.revoked_at && <Popconfirm title="吊销此令牌？外部调用将立即失效。" onConfirm={() => revokeToken.mutate(row.id)}><Button size="small" danger>吊销</Button></Popconfirm> },
      ]} /></Panel> },
    ]} />
    <Drawer title={editing ? '编辑 Webhook' : '新建 Webhook'} width={Math.min(560, window.innerWidth)} open={webhookOpen} onClose={() => setWebhookOpen(false)} destroyOnHidden footer={<div className="flex justify-end gap-2"><Button onClick={() => setWebhookOpen(false)}>取消</Button><Button type="primary" loading={saveWebhook.isPending} onClick={() => webhookForm.submit()}>保存</Button></div>}>
      <Form form={webhookForm} layout="vertical" onFinish={(values) => saveWebhook.mutate(values)}>
        <Form.Item name="name" label="配置名称" rules={[{ required: true }]}><Input maxLength={128} /></Form.Item>
        <Form.Item name="channel_type" label="通知渠道" rules={[{ required: true }]}><Select options={['FEISHU', 'WECOM', 'DINGTALK', 'GENERIC'].map((value) => ({ value, label: value }))} /></Form.Item>
        <Form.Item name="url" label="Webhook URL" rules={[{ required: !editing, message: '请输入 Webhook URL' }]} extra={editing ? '留空保留原 URL；完整地址不会回显。' : '非本机地址必须使用 HTTPS。'}><Input.Password autoComplete="off" placeholder={editing ? '已保存，留空不修改' : 'https://...'} /></Form.Item>
        <Form.Item name="secret" label="加签密钥（可选）" extra="留空保留原密钥。"><Input.Password autoComplete="new-password" /></Form.Item>
        <Form.Item name="trigger_events" label="触发事件" rules={[{ required: true }]}><Select mode="multiple" options={[{ value: 'SCAN_COMPLETED', label: '扫描完成' }, { value: 'CRITICAL_REACHABLE', label: '严重漏洞且 AI 可达' }]} /></Form.Item>
        <Form.Item name="enabled" label="启用通知" valuePropName="checked"><Switch /></Form.Item>
      </Form>
    </Drawer>
    <Modal title="创建个人 API Token" open={tokenOpen} onCancel={() => setTokenOpen(false)} onOk={() => tokenForm.submit()} confirmLoading={createToken.isPending} destroyOnHidden>
      <Form form={tokenForm} layout="vertical" onFinish={(values) => createToken.mutate(values)}><Form.Item name="name" label="用途名称" rules={[{ required: true }]}><Input placeholder="例如：本地 scagent-cli" /></Form.Item><Form.Item name="expires_at" label="过期时间（可选）"><DatePicker showTime className="w-full" /></Form.Item></Form>
    </Modal>
    <Modal title="请立即保存 Token" open={!!createdToken} footer={<Button type="primary" onClick={() => setCreatedToken('')}>我已安全保存</Button>} closable={false}>
      <Alert type="warning" showIcon message="此明文不会再次显示" description={<div className="mt-3"><Input.TextArea readOnly value={createdToken} rows={3} /><div className="mt-2"><CopyText text={createdToken}>复制 Token</CopyText></div></div>} />
    </Modal>
  </>
}
