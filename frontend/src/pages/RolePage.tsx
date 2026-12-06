import { useState } from 'react'
import { App as AntdApp, Button, Card, Checkbox, Drawer, Form, Input, Radio, Select, Tag } from 'antd'
import { PlusOutlined, SafetyCertificateOutlined } from '@ant-design/icons'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import { api, errorMessage } from '@/lib/api'
import { dataScopeNames } from '@/lib/constants'
import { QueryState } from '@/components/common'
import WorkspaceHeader from '@/components/WorkspaceHeader'
import type { Permission, Role } from '@/types'

const moduleNames: Record<string, string> = { task: '扫描任务', vuln: '漏洞与 SBOM', ai: 'AI Agent', git_config: 'Git 凭证', integration: '系统集成', iam: '组织与权限', audit: '审计日志' }

export default function RolePage() {
  const { message } = AntdApp.useApp()
  const [selectedId, setSelectedId] = useState<number>()
  const [open, setOpen] = useState(false)
  const [form] = Form.useForm()
  const [createForm] = Form.useForm()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const roles = useQuery({ queryKey: ['roles'], queryFn: () => api<Role[]>({ url: '/roles' }) })
  const permissions = useQuery({ queryKey: ['permissions'], queryFn: () => api<{ items: Permission[]; groups: Record<string, Permission[]> }>({ url: '/permissions' }) })
  const selected = roles.data?.find((role) => role.id === selectedId) ?? roles.data?.[0] ?? null
  const saveSelected = useMutation({ mutationFn: (values: Record<string, unknown>) => api<Role>({ method: 'PUT', url: `/roles/${selected?.id}`, data: { ...values, code: selected?.code, name: selected?.name, description: selected?.description } }), onSuccess: (role) => { message.success('角色权限已保存'); setSelectedId(role.id); queryClient.invalidateQueries({ queryKey: ['roles'] }); queryClient.invalidateQueries({ queryKey: ['roles', 'options'] }) }, onError: (error) => message.error(errorMessage(error)) })
  const create = useMutation({ mutationFn: (values: Record<string, unknown>) => api<Role>({ method: 'POST', url: '/roles', data: values }), onSuccess: (role) => { message.success('角色已创建'); setOpen(false); setSelectedId(role.id); queryClient.invalidateQueries({ queryKey: ['roles'] }); queryClient.invalidateQueries({ queryKey: ['roles', 'options'] }) }, onError: (error) => message.error(errorMessage(error)) })
  const selectedPermissionIds = selected ? permissions.data?.items.filter((permission) => selected.permission_codes?.includes(permission.code)).map((permission) => permission.id) ?? [] : []

  return <>
    <WorkspaceHeader title="组织架构与权限中心" description="左侧选择角色，右侧配置数据范围与模块权限矩阵。" tabs={[{ key: 'depts', label: '部门组织' }, { key: 'users', label: '用户管理' }, { key: 'roles', label: '角色与权限矩阵' }, { key: 'audit', label: '审计日志' }]} value="roles" onChange={(key) => { const routes = { depts: '/iam/departments', users: '/iam/users', audit: '/audit-logs' }; if (routes[key as keyof typeof routes]) navigate(routes[key as keyof typeof routes]) }} extra={<Button type="primary" icon={<PlusOutlined />} onClick={() => setOpen(true)}>新建角色</Button>} />
    <QueryState loading={roles.isLoading || permissions.isLoading} error={roles.error || permissions.error}>
      <div className="role-master-layout">
        <Card className="role-list-card" title="角色列表" extra={<Tag>{roles.data?.length ?? 0} 个角色</Tag>}>
          <div className="role-list">{roles.data?.map((role) => <button type="button" key={role.id} className={`role-list-button ${selected?.id === role.id ? 'active' : ''}`} onClick={() => setSelectedId(role.id)}><span className="role-list-icon"><SafetyCertificateOutlined /></span><span className="min-w-0 flex-1"><strong>{role.name}</strong><span className="font-mono-code text-xs text-slate-400">{role.code}</span></span><Tag>{role.permission_codes?.length ?? 0} 项</Tag></button>)}</div>
        </Card>
        <Card className="role-config-card" title={selected ? <div><h3 className="m-0 text-base">{selected.name}</h3><p className="mb-0 mt-1 text-xs font-normal text-slate-500">{selected.description || selected.code}</p></div> : '角色配置'} extra={<Button type="primary" disabled={!selected || selected.code === 'super_admin'} loading={saveSelected.isPending} onClick={() => form.submit()}>保存权限配置</Button>}>
          {selected && <Form key={selected.id} form={form} layout="vertical" initialValues={{ data_scope: selected.data_scope, permission_ids: selectedPermissionIds }} onFinish={(values) => saveSelected.mutate(values)}>
            <Form.Item name="data_scope" label="数据权限范围 (Data Scope)" rules={[{ required: true }]}><Radio.Group className="scope-options" disabled={selected.code === 'super_admin'}>{Object.entries(dataScopeNames).map(([value, label]) => <Radio.Button key={value} value={value}>{label}</Radio.Button>)}</Radio.Group></Form.Item>
            <Form.Item name="permission_ids" label="功能权限矩阵（按业务模块分组）" rules={[{ required: true, message: '至少选择一项权限' }]}><Checkbox.Group className="w-full"><div className="permission-matrix">{Object.entries(permissions.data?.groups ?? {}).map(([module, items]) => <section key={module}><h4>{moduleNames[module] ?? module}</h4><div className="grid gap-2 sm:grid-cols-2">{items.map((permission) => <Checkbox key={permission.id} value={permission.id} disabled={selected.code === 'super_admin'}><span>{permission.name}</span><div className="font-mono-code text-xs text-slate-400">{permission.code}</div></Checkbox>)}</div></section>)}</div></Checkbox.Group></Form.Item>
            {selected.code === 'super_admin' && <Tag color="warning">超级管理员始终保留全部权限与 ALL 数据范围</Tag>}
          </Form>}
        </Card>
      </div>
    </QueryState>
    <Drawer title="新建角色" width={Math.min(660, window.innerWidth)} open={open} onClose={() => setOpen(false)} destroyOnHidden footer={<div className="flex justify-end gap-2"><Button onClick={() => setOpen(false)}>取消</Button><Button type="primary" loading={create.isPending} onClick={() => createForm.submit()}>创建角色</Button></div>}>
      <Form form={createForm} layout="vertical" initialValues={{ code: '', name: '', data_scope: 'DEPT_ONLY', description: '', permission_ids: [] }} onFinish={(values) => create.mutate(values)}><div className="grid gap-4 sm:grid-cols-2"><Form.Item name="name" label="角色名称" rules={[{ required: true }]}><Input /></Form.Item><Form.Item name="code" label="角色编码" rules={[{ required: true, pattern: /^[a-z][a-z0-9_]+$/, message: '使用小写字母、数字和下划线' }]}><Input placeholder="security_reviewer" /></Form.Item></div><Form.Item name="data_scope" label="数据权限范围" rules={[{ required: true }]}><Select options={Object.entries(dataScopeNames).map(([value, label]) => ({ value, label }))} /></Form.Item><Form.Item name="description" label="角色说明"><Input.TextArea rows={2} /></Form.Item><Form.Item name="permission_ids" label="功能权限矩阵" rules={[{ required: true, message: '至少选择一项权限' }]}><Checkbox.Group className="w-full"><div className="permission-matrix">{Object.entries(permissions.data?.groups ?? {}).map(([module, items]) => <section key={module}><h4>{moduleNames[module] ?? module}</h4><div className="grid gap-2 sm:grid-cols-2">{items.map((permission) => <Checkbox key={permission.id} value={permission.id}><span>{permission.name}</span><div className="font-mono-code text-xs text-slate-400">{permission.code}</div></Checkbox>)}</div></section>)}</div></Checkbox.Group></Form.Item></Form>
    </Drawer>
  </>
}
