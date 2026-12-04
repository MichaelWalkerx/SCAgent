import { useEffect, useRef } from 'react'
import { App as AntdApp, Form, Input, Modal, Select, Switch } from 'antd'
import type { InputRef } from 'antd'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api, errorMessage } from '@/lib/api'
import type { GitConfig } from '@/types'

export default function GitConfigModal({ open, config, onClose, onSaved }: { open: boolean; config?: GitConfig | null; onClose: () => void; onSaved?: (config?: GitConfig) => void }) {
  const { message } = AntdApp.useApp()
  const [form] = Form.useForm()
  const nameInputRef = useRef<InputRef>(null)
  const authType = Form.useWatch('auth_type', form) ?? 'NONE'
  const queryClient = useQueryClient()
  const mutation = useMutation({
    mutationFn: (values: Record<string, unknown>) => api<GitConfig>({ method: config ? 'PUT' : 'POST', url: config ? `/git-configs/${config.id}` : '/git-configs', data: values }),
    onSuccess: (result) => {
      message.success(config ? 'Git 凭证已更新' : 'Git 凭证已创建')
      queryClient.invalidateQueries({ queryKey: ['git-configs'] })
      onSaved?.(result)
      onClose()
    },
    onError: (error) => message.error(errorMessage(error)),
  })

  useEffect(() => {
    if (open) form.setFieldsValue(config ? { ...config, secret: '', passphrase: '' } : { name: '', auth_type: 'NONE', username: '', secret: '', passphrase: '', skip_tls_verify: false })
    else form.resetFields()
  }, [open, config, form])

  return (
    <Modal
      title={config ? '编辑 Git 凭证' : '新建 Git 凭证'}
      open={open}
      onCancel={onClose}
      onOk={() => form.submit()}
      afterOpenChange={(visible) => {
        if (visible) nameInputRef.current?.focus({ cursor: 'start' })
      }}
      confirmLoading={mutation.isPending}
      okText="保存凭证"
      cancelText="取消"
      destroyOnHidden
      width={580}
    >
      <Form form={form} layout="vertical" onFinish={(values) => mutation.mutate(values)}>
        <Form.Item name="name" label="凭证名称" htmlFor="git-config-name" rules={[{ required: true, max: 128, message: '请输入不超过 128 字的名称' }]}>
          <Input id="git-config-name" ref={nameInputRef} autoFocus placeholder="例如：公司 GitLab 只读账号" />
        </Form.Item>
        <Form.Item name="auth_type" label="认证方式" rules={[{ required: true }]}>
          <Select options={[{ value: 'NONE', label: '无需认证（公开仓库）' }, { value: 'HTTP_TOKEN', label: 'HTTP Access Token' }, { value: 'HTTP_BASIC', label: 'HTTP Basic 账号密码' }, { value: 'SSH_KEY', label: 'SSH 私钥' }]} />
        </Form.Item>
        {(authType === 'HTTP_TOKEN' || authType === 'HTTP_BASIC') && (
          <Form.Item name="username" label="用户名" rules={authType === 'HTTP_BASIC' ? [{ required: true, message: 'Basic 认证必须填写用户名' }] : []}>
            <Input autoComplete="off" placeholder="Token 认证留空时使用 oauth2" />
          </Form.Item>
        )}
        {authType !== 'NONE' && (
          <Form.Item
            name="secret"
            label={authType === 'SSH_KEY' ? 'SSH 私钥' : authType === 'HTTP_BASIC' ? '密码' : 'Access Token'}
            rules={!config ? [{ required: true, message: '请输入认证密钥' }] : []}
            extra={config ? '留空则保留已保存的密钥，不会回显原密钥。' : '密钥在后端使用 AES-256-GCM 加密保存。'}
          >
            {authType === 'SSH_KEY' ? <Input.TextArea rows={6} className="font-mono-code" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" /> : <Input.Password autoComplete="new-password" />}
          </Form.Item>
        )}
        {authType === 'SSH_KEY' && (
          <Form.Item name="passphrase" label="私钥口令（可选）">
            <Input.Password autoComplete="new-password" />
          </Form.Item>
        )}
        <Form.Item name="skip_tls_verify" label="跳过 TLS 证书校验" valuePropName="checked" extra="仅限受控的私有 Git 测试环境，生产环境不建议开启。">
          <Switch />
        </Form.Item>
      </Form>
    </Modal>
  )
}
