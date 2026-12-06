import { useEffect, useState } from 'react'
import { App as AntdApp, Button, Card, Descriptions, Form, Input, InputNumber, Modal, Select, Table, Tag, TreeSelect } from 'antd'
import { DeleteOutlined, EditOutlined, PlusOutlined } from '@ant-design/icons'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import { api, errorMessage } from '@/lib/api'
import { formatTime } from '@/lib/constants'
import { QueryState } from '@/components/common'
import WorkspaceHeader from '@/components/WorkspaceHeader'
import DepartmentTree from '@/components/DepartmentTree'
import type { Department, Page, User } from '@/types'

type DepartmentOption = { title: string; value: number; children: DepartmentOption[] }

export default function DepartmentPage() {
  const { message, modal } = AntdApp.useApp()
  const [selected, setSelected] = useState<number>()
  const [editing, setEditing] = useState<Department | null>(null)
  const [modalOpen, setModalOpen] = useState(false)
  const [form] = Form.useForm()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const query = useQuery({ queryKey: ['departments'], queryFn: () => api<Department[]>({ url: '/departments/tree' }) })
  const selectedId = selected ?? query.data?.[0]?.id
  const users = useQuery({ queryKey: ['department-users', selectedId], queryFn: () => api<Page<User>>({ url: '/users', params: { dept_id: selectedId, page_size: 100 } }), enabled: !!selectedId })
  const flatten = (nodes: Department[]): Department[] => nodes.flatMap((node) => [node, ...flatten(node.children ?? [])])
  const current = flatten(query.data ?? []).find((item) => item.id === selectedId)
  const treeSelectData = (nodes: Department[]): DepartmentOption[] => nodes.map((node) => ({ title: node.name, value: node.id, children: treeSelectData(node.children ?? []) }))
  useEffect(() => { if (modalOpen) form.setFieldsValue(editing ? { ...editing } : { parent_id: selectedId ?? 1, sort_order: 0, status: 1 }) }, [modalOpen, editing, selectedId, form])
  const save = useMutation({ mutationFn: (values: Record<string, unknown>) => api<Department>({ method: editing ? 'PUT' : 'POST', url: editing ? `/departments/${editing.id}` : '/departments', data: values }), onSuccess: (department) => { message.success(editing ? '部门信息已更新' : '子部门已创建'); setSelected(department.id); setModalOpen(false); queryClient.invalidateQueries({ queryKey: ['departments'] }) }, onError: (error) => message.error(errorMessage(error)) })
  const remove = useMutation({ mutationFn: (id: number) => api({ method: 'DELETE', url: `/departments/${id}` }), onSuccess: () => { message.success('部门已删除'); setSelected(1); queryClient.invalidateQueries({ queryKey: ['departments'] }) }, onError: (error) => message.error(errorMessage(error)) })
  const openCreate = () => { setEditing(null); setModalOpen(true) }

  return <>
    <WorkspaceHeader title="组织架构与权限中心" description="物化路径部门树、用户角色、权限矩阵与审计记录。" tabs={[{ key: 'depts', label: '部门组织' }, { key: 'users', label: '用户管理' }, { key: 'roles', label: '角色与权限矩阵' }, { key: 'audit', label: '审计日志' }]} value="depts" onChange={(key) => { const routes = { users: '/iam/users', roles: '/iam/roles', audit: '/audit-logs' }; if (routes[key as keyof typeof routes]) navigate(routes[key as keyof typeof routes]) }} />
    <div className="department-layout-v2">
      <Card className="department-tree-card" title="部门架构树" extra={<Button type="link" size="small" icon={<PlusOutlined />} onClick={openCreate}>新建</Button>}>
        <QueryState loading={query.isLoading} error={query.error}><DepartmentTree departments={query.data ?? []} selected={selectedId} onSelect={setSelected} /></QueryState>
      </Card>
      <div className="stack-16 min-w-0">
        <Card className="department-detail-card">
          {current ? <><div className="department-detail-title"><div><h3>{current.name}</h3><p><span className="font-mono-code">{current.code}</span> · 物化路径 {current.ancestors}</p></div><div className="inline-flex"><Button icon={<EditOutlined />} onClick={() => { setEditing(current); setModalOpen(true) }}>编辑</Button><Button danger icon={<DeleteOutlined />} disabled={current.id === 1} onClick={() => modal.confirm({ title: `删除 ${current.name}？`, content: '只有不存在子部门和直属用户的部门可以删除。', okText: '删除', okButtonProps: { danger: true }, cancelText: '取消', onOk: () => remove.mutateAsync(current.id) })}>删除</Button></div></div><Descriptions column={{ xs: 1, md: 3 }} items={[{ key: 'status', label: '状态', children: <Tag color={current.status === 1 ? 'success' : 'default'}>{current.status === 1 ? '启用' : '停用'}</Tag> }, { key: 'sort', label: '排序值', children: current.sort_order }, { key: 'children', label: '直属子部门', children: current.children?.length ?? 0 }]} /></> : <span className="text-slate-500">请选择左侧部门</span>}
        </Card>
        <Card className="department-members-card" title="部门直属成员" extra={<Tag>{users.data?.total ?? 0} 人</Tag>}>
          <QueryState loading={users.isLoading} error={users.error}><Table<User> rowKey="id" dataSource={users.data?.items ?? []} pagination={false} scroll={{ x: 760 }} columns={[{ title: '成员', render: (_, row) => <div><div className="font-medium">{row.display_name}</div><div className="text-xs text-slate-400">{row.username}</div></div> }, { title: '邮箱', dataIndex: 'email' }, { title: '绑定角色', dataIndex: 'roles', render: (roles: User['roles']) => <div className="flex flex-wrap gap-1">{roles.map((role) => <Tag key={role.id}>{role.name}</Tag>)}</div> }, { title: '状态', dataIndex: 'status', render: (value) => <Tag color={value === 1 ? 'success' : 'default'}>{value === 1 ? '正常' : '禁用'}</Tag> }, { title: '最近登录', dataIndex: 'last_login_at', render: formatTime }]} /></QueryState>
        </Card>
      </div>
    </div>
    <Modal title={editing ? '编辑部门' : '新建子部门'} open={modalOpen} onCancel={() => setModalOpen(false)} onOk={() => form.submit()} confirmLoading={save.isPending} okText="保存" cancelText="取消" destroyOnHidden><Form form={form} layout="vertical" onFinish={(values) => save.mutate(values)}><Form.Item name="parent_id" label="上级部门" rules={[{ required: true, message: '请选择上级部门' }]}><TreeSelect treeData={treeSelectData(query.data ?? [])} treeDefaultExpandAll disabled={editing?.id === 1} /></Form.Item><Form.Item name="name" label="部门名称" rules={[{ required: true, max: 128 }]}><Input /></Form.Item><Form.Item name="code" label="部门编码" rules={[{ required: true, max: 64 }]}><Input placeholder="例如：SEC_ENGINEERING" /></Form.Item><Form.Item name="sort_order" label="排序值"><InputNumber className="w-full" min={0} max={10000} /></Form.Item><Form.Item name="status" label="部门状态"><Select options={[{ value: 1, label: '启用' }, { value: 0, label: '停用' }]} disabled={editing?.id === 1} /></Form.Item></Form></Modal>
  </>
}
