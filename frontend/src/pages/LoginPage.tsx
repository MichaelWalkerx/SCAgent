import { Alert, App as AntdApp, Button, Form, Input } from 'antd'
import { LockOutlined, SafetyCertificateOutlined, UserOutlined } from '@ant-design/icons'
import { useLocation, useNavigate } from 'react-router'
import { useState } from 'react'
import { api, errorMessage } from '@/lib/api'
import { useAuth } from '@/store/auth'
import type { LoginResult } from '@/types'

export default function LoginPage() {
  const { message } = AntdApp.useApp()
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const setSession = useAuth((state) => state.setSession)
  const navigate = useNavigate()
  const location = useLocation()
  return <div className="login-page"><section className="login-intro"><div className="login-brand"><SafetyCertificateOutlined /><span>SCAgent</span><span className="ai-badge">AI</span></div><h1>让开源风险，<br />有证据可循。</h1><p>多语言软件成分分析、多源漏洞情报和 AI 可达性初筛，帮助研发与安全团队把修复资源投入真正重要的风险。</p><div className="login-features"><span>五种语言生态</span><span>CycloneDX 1.7</span><span>只读 Agent 工具</span><span>部门级数据隔离</span></div></section><section className="login-form-wrap"><div className="login-form"><h2>欢迎回来</h2><p className="mb-6 text-slate-500">登录企业安全工作台</p>{error && <Alert className="mb-4" type="error" showIcon message={error} />}<Form layout="vertical" requiredMark={false} onFinish={async (values) => { setLoading(true); setError(''); try { const result = await api<LoginResult>({ method: 'POST', url: '/auth/login', data: { identifier: values.identifier, password: values.password } }); setSession(result.access_token, result.refresh_token, result.user); message.success(`欢迎，${result.user.display_name}`); navigate((location.state as { from?: string })?.from ?? '/dashboard', { replace: true }) } catch (reason) { setError(errorMessage(reason, '登录失败')) } finally { setLoading(false) } }}><Form.Item name="identifier" label="账号或邮箱" rules={[{ required: true, message: '请输入账号或邮箱' }]}><Input size="large" prefix={<UserOutlined />} autoComplete="username" placeholder="请输入账号或邮箱" autoFocus /></Form.Item><Form.Item name="password" label="密码" rules={[{ required: true, message: '请输入密码' }]}><Input.Password size="large" prefix={<LockOutlined />} autoComplete="current-password" placeholder="请输入密码" /></Form.Item><Button type="primary" htmlType="submit" size="large" block loading={loading}>安全登录</Button></Form><Alert className="mt-6" type="info" showIcon message="首次部署" description="初始账号为 admin。密码由 SCAGENT_INIT_ADMIN_PASSWORD 指定，未指定时仅在后端首次启动日志中生成。" /></div><p className="login-footer">SCAgent · 真实数据 · 可验证证据 · 安全修复</p></section></div>
}
