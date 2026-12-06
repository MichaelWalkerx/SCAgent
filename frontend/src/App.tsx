import { lazy, Suspense } from 'react'
import { App as AntdApp, ConfigProvider, Spin, theme } from 'antd'
import zhCN from 'antd/locale/zh_CN'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Navigate, Route, Routes } from 'react-router'
import AppLayout from '@/components/AppLayout'
import { AuthRoute } from '@/components/common'
import LoginPage from '@/pages/LoginPage'

const DashboardPage = lazy(() => import('@/pages/DashboardPage'))
const TaskListPage = lazy(() => import('@/pages/TaskListPage'))
const TaskCreatePage = lazy(() => import('@/pages/TaskCreatePage'))
const TaskDetailPage = lazy(() => import('@/pages/TaskDetailPage'))
const OnlineLookupPage = lazy(() => import('@/pages/OnlineLookupPage'))
const AssetSearchPage = lazy(() => import('@/pages/AssetSearchPage'))
const GitConfigPage = lazy(() => import('@/pages/GitConfigPage'))
const IntegrationPage = lazy(() => import('@/pages/IntegrationPage'))
const PoliciesPage = lazy(() => import('@/pages/PoliciesPage'))
const WebhookTokenPage = lazy(() => import('@/pages/WebhookTokenPage'))
const DepartmentPage = lazy(() => import('@/pages/DepartmentPage'))
const UserPage = lazy(() => import('@/pages/UserPage'))
const RolePage = lazy(() => import('@/pages/RolePage'))
const AuditLogPage = lazy(() => import('@/pages/AuditLogPage'))
const queryClient = new QueryClient({ defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false, staleTime: 10000 }, mutations: { retry: 0 } } })

export default function App() {
  return <ConfigProvider locale={zhCN} theme={{ algorithm: theme.defaultAlgorithm, token: { colorPrimary: '#1677FF', colorInfo: '#1677FF', colorTextBase: '#0F172A', borderRadius: 8, fontFamily: "Inter, -apple-system, BlinkMacSystemFont, 'PingFang SC', 'Microsoft YaHei', sans-serif" }, components: { Card: { headerFontSize: 14 }, Table: { headerBg: '#F8FAFC', headerColor: '#475569' } } }}>
    <AntdApp><QueryClientProvider client={queryClient}><Suspense fallback={<div className="flex min-h-screen items-center justify-center"><Spin size="large" /></div>}>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route element={<AuthRoute><AppLayout /></AuthRoute>}>
          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="/dashboard" element={<AuthRoute permission="task:read"><DashboardPage /></AuthRoute>} />
          <Route path="/tasks" element={<AuthRoute permission="task:read"><TaskListPage /></AuthRoute>} />
          <Route path="/tasks/create" element={<AuthRoute permission="task:create"><TaskCreatePage /></AuthRoute>} />
          <Route path="/tasks/:id" element={<AuthRoute permission="task:read"><TaskDetailPage /></AuthRoute>} />
          <Route path="/assets/search" element={<AuthRoute permission="vuln:read"><AssetSearchPage /></AuthRoute>} />
          <Route path="/vulns/lookup" element={<AuthRoute permission="vuln:read"><OnlineLookupPage /></AuthRoute>} />
          <Route path="/git-configs" element={<AuthRoute permission="git_config:read"><GitConfigPage /></AuthRoute>} />
          <Route path="/settings/integrations" element={<AuthRoute permission="integration:manage"><IntegrationPage /></AuthRoute>} />
          <Route path="/settings/policies" element={<AuthRoute permission="task:read"><PoliciesPage /></AuthRoute>} />
          <Route path="/settings/webhooks" element={<AuthRoute permission="integration:manage"><WebhookTokenPage /></AuthRoute>} />
          <Route path="/iam/departments" element={<AuthRoute permission="dept:manage"><DepartmentPage /></AuthRoute>} />
          <Route path="/iam/users" element={<AuthRoute permission="user:manage"><UserPage /></AuthRoute>} />
          <Route path="/iam/roles" element={<AuthRoute permission="role:manage"><RolePage /></AuthRoute>} />
          <Route path="/audit-logs" element={<AuthRoute permission="audit:read"><AuditLogPage /></AuthRoute>} />
        </Route>
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Routes>
    </Suspense></QueryClientProvider></AntdApp>
  </ConfigProvider>
}
