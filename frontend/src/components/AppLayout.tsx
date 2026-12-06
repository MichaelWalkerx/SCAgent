import { useState } from 'react'
import { App as AntdApp, Avatar, Button, Drawer, Dropdown, Form, Input, Menu, Modal, Tag, message } from 'antd'
import { AuditOutlined, BellOutlined, BranchesOutlined, DashboardOutlined, DownOutlined, FileProtectOutlined, GlobalOutlined, KeyOutlined, MenuOutlined, SafetyCertificateOutlined, ScanOutlined, SearchOutlined, SettingOutlined, TeamOutlined, UserOutlined } from '@ant-design/icons'
import { Outlet, useLocation, useNavigate } from 'react-router'
import { useQuery } from '@tanstack/react-query'
import { api, client, errorMessage } from '@/lib/api'
import { useAuth } from '@/store/auth'
import { dataScopeNames } from '@/lib/constants'

const menuGroups = [
  { label: '核心工作台', items: [
    { key: '/dashboard', label: '安全态势总览', shortLabel: '安全态势', icon: <DashboardOutlined />, permission: 'task:read' },
    { key: '/tasks', label: '扫描任务中心', shortLabel: '扫描任务', icon: <ScanOutlined />, permission: 'task:read' },
    { key: '/assets/search', label: '全局组件 0-day 反查', shortLabel: '0-day 反查', icon: <SearchOutlined />, permission: 'vuln:read' },
    { key: '/vulns/lookup', label: '在线漏洞情报查询', shortLabel: '漏洞情报', icon: <GlobalOutlined />, permission: 'vuln:read' },
  ] },
  { label: '凭证与情报源', icon: <KeyOutlined />, items: [
    { key: '/git-configs', label: 'Git 凭证管理', shortLabel: 'Git 凭证管理', icon: <BranchesOutlined />, permission: 'git_config:read' },
    { key: '/settings/integrations', label: '漏洞情报与 AI 集成', shortLabel: '集成配置', icon: <SettingOutlined />, permission: 'integration:manage' },
    { key: '/settings/policies', label: '许可证策略与 AI 成本', shortLabel: '策略与成本', icon: <FileProtectOutlined />, permission: 'task:read' },
    { key: '/settings/webhooks', label: 'Webhook 与个人 Token', shortLabel: 'Webhook 与 Token', icon: <BellOutlined />, permission: 'integration:manage' },
  ] },
  { label: '组织与权限', icon: <TeamOutlined />, items: [
    { key: '/iam/departments', label: '部门组织管理', shortLabel: '部门组织', icon: <TeamOutlined />, permission: 'dept:manage' },
    { key: '/iam/users', label: '用户与角色分配', shortLabel: '用户管理', icon: <UserOutlined />, permission: 'user:manage' },
    { key: '/iam/roles', label: '角色与 RBAC', shortLabel: '角色权限', icon: <SafetyCertificateOutlined />, permission: 'role:manage' },
    { key: '/audit-logs', label: '系统审计日志', shortLabel: '审计日志', icon: <AuditOutlined />, permission: 'audit:read' },
  ] },
]

export default function AppLayout() {
  const [mobileOpen, setMobileOpen] = useState(false)
  const [passwordOpen, setPasswordOpen] = useState(false)
  const [passwordForm] = Form.useForm()
  const { currentUser, clearSession, permissions } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [messageApi, contextHolder] = message.useMessage()
  const { modal } = AntdApp.useApp()
  const health = useQuery({ queryKey: ['health'], queryFn: async () => (await client.get('/healthz', { baseURL: '', timeout: 5000 })).data, refetchInterval: 30000, retry: false })
  const selectedKey = location.pathname.startsWith('/tasks') ? '/tasks' : location.pathname
  const groups = menuGroups.map((group) => ({ ...group, items: group.items.filter((item) => permissions.includes(item.permission)) })).filter((group) => group.items.length > 0)
  const coreNavigation = groups[0]?.items ?? []
  const navigationGroups = groups.slice(1)
  const go = (key: string) => { setMobileOpen(false); navigate(key) }
  const logout = () => modal.confirm({ title: '退出当前账号？', content: '退出将清除本机保存的登录状态。', okText: '退出登录', cancelText: '取消', onOk: async () => {
    try { await api({ method: 'POST', url: '/auth/logout' }) } catch { /* local logout still proceeds */ }
    clearSession(); navigate('/login', { replace: true })
  } })
  const brand = <button type="button" className="brand" aria-label="返回安全态势总览" onClick={() => go('/dashboard')}>
    <span className="brand-mark"><SafetyCertificateOutlined /></span>
    <span className="brand-copy"><span className="brand-name">SCAgent</span><span className="brand-subtitle">开源软件安全分析</span></span>
  </button>
  const mobileNavigation = <div className="mobile-nav-content">
    <nav className="sidebar-nav" aria-label="移动端主导航">{groups.map((group) => <div key={group.label} className="nav-group"><div className="nav-group-title">{group.label}</div><Menu theme="dark" mode="inline" selectedKeys={[selectedKey]} items={group.items.map(({ key, label, icon }) => ({ key, label, icon }))} onClick={({ key }) => go(key)} /></div>)}</nav>
    <div className="sidebar-user"><div className="flex items-center gap-2.5"><Avatar className="bg-blue-600">{currentUser?.display_name?.slice(0, 1)}</Avatar><div className="min-w-0 flex-1"><div className="truncate text-xs font-semibold text-white">{currentUser?.display_name}</div><div className="truncate text-[11px] text-slate-400">{currentUser?.department?.name}</div></div></div><div className="mt-2 flex flex-wrap gap-1">{currentUser?.roles?.map((role) => <Tag key={role.id} className="m-0 border-slate-700 bg-slate-800 text-[10px] text-slate-300">{role.name} · {dataScopeNames[role.data_scope]}</Tag>)}</div></div>
  </div>
  return <div className="app-shell">{contextHolder}
    <header className="top-header">
      <Button className="mobile-menu-button" type="text" aria-label="打开菜单" icon={<MenuOutlined />} onClick={() => setMobileOpen(true)} />
      {brand}
      <nav className="desktop-nav" aria-label="主导航">
        <div className="desktop-nav-inner">
          {coreNavigation.map((item) => <button key={item.key} type="button" className={`nav-link ${selectedKey === item.key ? 'nav-link-active' : ''}`} aria-current={selectedKey === item.key ? 'page' : undefined} onClick={() => go(item.key)}>{item.icon}<span>{item.shortLabel}</span></button>)}
          {navigationGroups.map((group) => {
            const active = group.items.some((item) => item.key === selectedKey)
            return <Dropdown key={group.label} trigger={['click']} placement="bottomLeft" overlayClassName="nav-dropdown" menu={{ selectedKeys: active ? [selectedKey] : [], items: group.items.map(({ key, shortLabel, icon }) => ({ key, label: shortLabel, icon })), onClick: ({ key }) => go(key) }}>
              <button type="button" className={`nav-link nav-group-trigger ${active ? 'nav-link-active' : ''}`} aria-label={group.label} aria-haspopup="menu">{'icon' in group ? group.icon : <KeyOutlined />}<span>{group.label}</span><DownOutlined className="nav-group-chevron" /></button>
            </Dropdown>
          })}
        </div>
      </nav>
      <div className="topbar-actions">
        <div role="status" className={`health-chip ${health.isError ? 'health-offline' : health.isPending ? 'health-pending' : ''}`} title="后端 API 服务状态"><span className="health-dot" />{health.isPending ? '服务检测中' : health.isError ? 'API 连接异常' : 'API 服务正常'}</div>
        <span className="topbar-divider" aria-hidden="true" />
        <Dropdown trigger={['click']} placement="bottomRight" menu={{ items: [{ key: 'password', icon: <KeyOutlined />, label: '修改密码', onClick: () => setPasswordOpen(true) }, { type: 'divider' }, { key: 'logout', label: '退出登录', onClick: logout }] }} popupRender={(menu) => <div className="account-dropdown"><div className="account-card"><div className="flex items-center gap-2.5"><Avatar className="user-avatar">{currentUser?.display_name?.slice(0, 1)}</Avatar><div className="min-w-0 flex-1"><div className="truncate font-semibold">{currentUser?.display_name}</div><div className="truncate text-xs text-slate-500">{currentUser?.department?.name}</div></div></div><div className="mt-2 flex flex-wrap gap-1">{currentUser?.roles?.map((role) => <Tag key={role.id} className="m-0">{role.name} · {dataScopeNames[role.data_scope]}</Tag>)}</div></div>{menu}</div>}>
          <Button type="text" className="user-menu-trigger" aria-label="账号设置"><Avatar size={30} className="user-avatar">{currentUser?.display_name?.slice(0, 1)}</Avatar><span className="user-name">{currentUser?.display_name}</span><DownOutlined className="user-chevron" /></Button>
        </Dropdown>
      </div>
    </header>
    <main className="main-content"><Outlet /></main>
    <Drawer className="mobile-nav-drawer" placement="left" width={280} open={mobileOpen} onClose={() => setMobileOpen(false)} title={brand} closable>{mobileNavigation}</Drawer>
    <Modal title="修改登录密码" open={passwordOpen} onCancel={() => { setPasswordOpen(false); passwordForm.resetFields() }} onOk={() => passwordForm.submit()} okText="保存新密码" cancelText="取消" destroyOnHidden>
      <Form form={passwordForm} layout="vertical" onFinish={async (values) => { try { await api({ method: 'PUT', url: '/auth/password', data: values }); messageApi.success('密码已更新'); setPasswordOpen(false); passwordForm.resetFields() } catch (error) { messageApi.error(errorMessage(error)) } }}>
        <Form.Item name="old_password" label="当前密码" rules={[{ required: true, message: '请输入当前密码' }]}><Input.Password autoComplete="current-password" /></Form.Item>
        <Form.Item name="new_password" label="新密码" rules={[{ required: true, message: '请输入新密码' }, { min: 8, max: 72, message: '密码长度须为 8–72 个字符' }]}><Input.Password autoComplete="new-password" /></Form.Item>
      </Form>
    </Modal>
  </div>
}
