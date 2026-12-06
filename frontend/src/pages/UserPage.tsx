import { useEffect, useState } from 'react'
import { App as AntdApp, Button, Card, Form, Input, Modal, Select, Switch, Table, Tag, TreeSelect, Typography } from 'antd'
import { EditOutlined, KeyOutlined, PlusOutlined, SearchOutlined, StopOutlined } from '@ant-design/icons'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import { api, errorMessage } from '@/lib/api'
import { formatTime } from '@/lib/constants'
import { QueryState } from '@/components/common'
import WorkspaceHeader from '@/components/WorkspaceHeader'
import type { Department, Page, Role, User } from '@/types'

type DepartmentOption = { title: string; value: number; children: DepartmentOption[] }

export default function UserPage() {
  const { message, modal } = AntdApp.useApp()
  const [department, setDepartment] = useState<number>()
  const [keyword, setKeyword] = useState('')
  const [page, setPage] = useState(1)
  const [selectedRowKeys, setSelectedRowKeys] = useState<number[]>([])
  const [editing, setEditing] = useState<User | null>(null)
  const [open, setOpen] = useState(false)
  const [resetUser, setResetUser] = useState<User | null>(null)
  const [form] = Form.useForm()
  const [resetForm] = Form.useForm()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const departments = useQuery({ queryKey: ['departments'], queryFn: () => api<Department[]>({ url: '/departments/tree' }) })
  const roles = useQuery({ queryKey: ['roles', 'options'], queryFn: () => api<Role[]>({ url: '/roles/options' }) })
  const users = useQuery({ queryKey: ['users', department, keyword, page], queryFn: () => api<Page<User>>({ url: '/users', params: { dept_id: department, keyword, page, page_size: 20 } }), placeholderData: keepPreviousData })
  const invalidate = () => { queryClient.invalidateQueries({ queryKey: ['users'] }); queryClient.invalidateQueries({ queryKey: ['department-users'] }) }
  const save = useMutation({ mutationFn: (values: Record<string, unknown>) => api<User | { user: User; temporary_password?: string }>({ method: editing ? 'PUT' : 'POST', url: editing ? `/users/${editing.id}` : '/users', data: values }), onSuccess: (result) => { const temporary = 'temporary_password' in result ? result.temporary_password : undefined; setOpen(false); invalidate(); if (temporary) showPassword(temporary); else message.success('用户信息已保存') }, onError: (error) => message.error(errorMessage(error)) })
  const reset = useMutation({ mutationFn: (values: { password?: string }) => api<{ temporary_password: string }>({ method: 'POST', url: `/users/${resetUser?.id}/reset-password`, data: values }), onSuccess: (result) => { setResetUser(null); resetForm.resetFields(); showPassword(result.temporary_password) }, onError: (error) => message.error(errorMessage(error)) })
  const batchDisable = useMutation({
    mutationFn: async (rows: User[]) => {
      await Promise.all(rows.map((row) => api({
        method: 'PUT',
        url: `/users/${row.id}`,
        data: {
          dept_id: row.dept_id ?? row.department.id,
          username: row.username,
          email: row.email,
          display_name: row.display_name,
          status: 0,
          role_ids: row.role_ids ?? row.roles.map((role) => role.id),
        },
      })))
    },
    onSuccess: (_, rows) => { message.success(`已停用 ${rows.length} 位用户`); setSelectedRowKeys([]); invalidate() },
    onError: (error) => message.error(errorMessage(error)),
  })
  const showPassword = (password: string) => modal.success({ title: '一次性临时密码', content: <div><p>请通过安全渠道交给用户，并提醒首次登录后立即修改。此密码不会再次显示。</p><Typography.Text copyable className="font-mono-code text-base">{password}</Typography.Text></div>, okText: '已安全保存' })
  const treeData = (nodes: Department[]): DepartmentOption[] => nodes.map((node) => ({ title: node.name, value: node.id, children: treeData(node.children ?? []) }))
  const flatten = (nodes: Department[]): Department[] => nodes.flatMap((node) => [node, ...flatten(node.children ?? [])])
  useEffect(() => { if (open) form.setFieldsValue(editing ? { ...editing, enabled: editing.status === 1, password: '' } : { dept_id: department ?? 1, role_ids: [], enabled: true, password: '' }) }, [open, editing, department, form])

  return <>
    <WorkspaceHeader title="组织架构与权限中心" description="统一行高用户表、角色分配和批量账号管理。" tabs={[{ key: 'depts', label: '部门组织' }, { key: 'users', label: '用户管理' }, { key: 'roles', label: '角色与权限矩阵' }, { key: 'audit', label: '审计日志' }]} value="users" onChange={(key) => { const routes = { depts: '/iam/departments', roles: '/iam/roles', audit: '/audit-logs' }; if (routes[key as keyof typeof routes]) navigate(routes[key as keyof typeof routes]) }} extra={<Button type="primary" icon={<PlusOutlined />} onClick={() => { setEditing(null); setOpen(true) }}>新建用户</Button>} />
    <Card className="workspace-toolbar" styles={{ body: { padding: 12 } }}>
      <Input.Search allowClear prefix={<SearchOutlined />} placeholder="搜索姓名、账号或邮箱" className="workspace-search" onSearch={(value) => { setKeyword(value); setPage(1); setSelectedRowKeys([]) }} />
      <Select allowClear showSearch optionFilterProp="label" placeholder="全部部门" className="w-44" options={flatten(departments.data ?? []).map((item) => ({ value: item.id, label: item.name }))} onChange={(value) => { setDepartment(value); setPage(1); setSelectedRowKeys([]) }} />
      {selectedRowKeys.length > 0 && <div className="batch-bar"><span>已选 {selectedRowKeys.length} 人</span><Button size="small" danger icon={<StopOutlined />} loading={batchDisable.isPending} onClick={() => { const rows = (users.data?.items ?? []).filter((row) => selectedRowKeys.includes(row.id) && row.username !== 'admin'); if (!rows.length) { message.warning('当前账号不能批量停用'); return } batchDisable.mutate(rows) }}>批量停用</Button></div>}
    </Card>
    <Card className="user-table-card">
      <QueryState loading={users.isLoading} error={users.error}><Table<User> className="user-table" rowKey="id" dataSource={users.data?.items ?? []} scroll={{ x: 1050 }} rowSelection={{ selectedRowKeys, onChange: (keys) => setSelectedRowKeys(keys as number[]) }} pagination={{ current: page, pageSize: 20, total: users.data?.total ?? 0, onChange: (next) => { setPage(next); setSelectedRowKeys([]) }, showTotal: (total) => `共 ${total} 位用户` }} columns={[{ title: '用户', width: 210, render: (_, row) => <div className="user-cell"><span className="user-avatar">{row.display_name.slice(0, 1)}</span><div><div className="font-medium">{row.display_name}</div><div className="text-xs text-slate-400">{row.username}</div></div></div> }, { title: '邮箱', dataIndex: 'email', width: 230 }, { title: '主部门', render: (_, row) => row.department.name, width: 150 }, { title: '角色', dataIndex: 'roles', width: 230, render: (roles: Role[]) => <div className="inline-flex items-center gap-1">{roles.slice(0, 2).map((role) => <Tag key={role.id}>{role.name}</Tag>)}{roles.length > 2 && <Tag>+{roles.length - 2}</Tag>}</div> }, { title: '状态', dataIndex: 'status', width: 100, render: (value) => <Tag color={value === 1 ? 'success' : 'default'}>{value === 1 ? '正常' : '禁用'}</Tag> }, { title: '最近登录', dataIndex: 'last_login_at', width: 170, render: formatTime }, { title: '操作', width: 150, render: (_, row) => <><Button type="text" icon={<EditOutlined />} aria-label={`编辑 ${row.display_name}`} onClick={() => { setEditing(row); setOpen(true) }} /><Button type="text" icon={<KeyOutlined />} aria-label={`重置 ${row.display_name} 的密码`} onClick={() => setResetUser(row)} /></> }]} /></QueryState>
    </Card>
    <Modal title={editing ? '编辑用户' : '新建用户'} open={open} onCancel={() => setOpen(false)} onOk={() => form.submit()} confirmLoading={save.isPending} okText="保存用户" cancelText="取消" destroyOnHidden><Form form={form} layout="vertical" onFinish={(values) => { const { enabled, ...data } = values; save.mutate({ ...data, status: enabled ? 1 : 0 }) }}><Form.Item name="display_name" label="姓名" rules={[{ required: true }]}><Input /></Form.Item><Form.Item name="username" label="登录账号" rules={[{ required: true }]}><Input autoComplete="off" /></Form.Item><Form.Item name="email" label="邮箱" rules={[{ required: true, type: 'email' }]}><Input /></Form.Item><Form.Item name="dept_id" label="主部门" rules={[{ required: true }]}><TreeSelect treeData={treeData(departments.data ?? [])} treeDefaultExpandAll /></Form.Item><Form.Item name="role_ids" label="分配角色" rules={[{ required: true, message: '至少分配一个角色' }]}><Select mode="multiple" optionFilterProp="label" options={roles.data?.map((role) => ({ value: role.id, label: `${role.name} · ${role.data_scope}` }))} /></Form.Item>{!editing && <Form.Item name="password" label="初始密码（可选）" rules={[{ min: 8, max: 72, message: '密码长度须为 8–72 个字符' }]} extra="留空将生成一次性随机密码。"><Input.Password autoComplete="new-password" /></Form.Item>}<Form.Item name="enabled" label="允许登录" valuePropName="checked"><Switch disabled={editing?.username === 'admin'} /></Form.Item></Form></Modal>
    <Modal title={`重置 ${resetUser?.display_name ?? ''} 的密码`} open={!!resetUser} onCancel={() => setResetUser(null)} onOk={() => resetForm.submit()} confirmLoading={reset.isPending} okText="重置密码" cancelText="取消" destroyOnHidden><Form form={resetForm} layout="vertical" onFinish={(values) => reset.mutate(values)}><Form.Item name="password" label="新密码（可选）" rules={[{ min: 8, max: 72 }]} extra="留空将生成随机临时密码。"><Input.Password autoComplete="new-password" /></Form.Item></Form></Modal>
  </>
}
