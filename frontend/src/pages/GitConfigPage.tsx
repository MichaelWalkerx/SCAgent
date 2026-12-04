import { useState } from 'react'
import { App as AntdApp, Button, Table, Tag } from 'antd'
import { DeleteOutlined, EditOutlined, PlusOutlined } from '@ant-design/icons'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, errorMessage } from '@/lib/api'
import { formatTime } from '@/lib/constants'
import { PageHeading, Panel, Permission, QueryState } from '@/components/common'
import GitConfigModal from '@/components/GitConfigModal'
import type { GitConfig } from '@/types'

export default function GitConfigPage() {
  const { message, modal } = AntdApp.useApp()
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<GitConfig | null>(null)
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: ['git-configs'], queryFn: () => api<GitConfig[]>({ url: '/git-configs' }) })
  const remove = useMutation({ mutationFn: (id: number) => api({ method: 'DELETE', url: `/git-configs/${id}` }), onSuccess: () => { message.success('凭证已删除'); queryClient.invalidateQueries({ queryKey: ['git-configs'] }) }, onError: (error) => message.error(errorMessage(error)) })
  return <><PageHeading title="Git 凭证管理" description="凭证仅用于受控 Git 连接；密钥不会通过查询接口返回。" extra={<Permission code="git_config:write"><Button type="primary" icon={<PlusOutlined />} onClick={() => { setEditing(null); setOpen(true) }}>新建凭证</Button></Permission>} /><Panel><QueryState loading={query.isLoading} error={query.error}><Table<GitConfig> rowKey="id" dataSource={query.data ?? []} scroll={{ x: 850 }} columns={[{ title: '凭证名称', dataIndex: 'name', render: (value) => <span className="font-medium">{value}</span> }, { title: '认证方式', dataIndex: 'auth_type', render: (value) => <Tag color={value === 'SSH_KEY' ? 'purple' : 'blue'}>{value}</Tag> }, { title: '用户名', dataIndex: 'username', render: (value) => value || '—' }, { title: '密钥状态', dataIndex: 'has_secret', render: (value) => value ? <Tag color="success">已加密保存</Tag> : <Tag>无需密钥</Tag> }, { title: 'TLS 校验', dataIndex: 'skip_tls_verify', render: (value) => value ? <Tag color="warning">已跳过</Tag> : <Tag color="success">正常校验</Tag> }, { title: '创建时间', dataIndex: 'created_at', render: formatTime }, { title: '操作', render: (_, row) => <Permission code="git_config:write"><Button type="text" icon={<EditOutlined />} aria-label={`编辑 ${row.name}`} onClick={() => { setEditing(row); setOpen(true) }} /><Button type="text" danger icon={<DeleteOutlined />} aria-label={`删除 ${row.name}`} onClick={() => modal.confirm({ title: '删除 Git 凭证？', content: '已被任务引用的凭证不能删除。', okText: '删除', okButtonProps: { danger: true }, cancelText: '取消', onOk: () => remove.mutateAsync(row.id) })} /></Permission> }]} /></QueryState></Panel><GitConfigModal open={open} config={editing} onClose={() => { setOpen(false); setEditing(null) }} /></>
}
