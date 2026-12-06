import { useState } from 'react'
import { Alert, App as AntdApp, Button, Checkbox, Form, Input, Progress, Select, Switch, Tabs, Upload } from 'antd'
import { BranchesOutlined, CloudUploadOutlined, InboxOutlined, PlusOutlined, SafetyCertificateOutlined } from '@ant-design/icons'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import type { UploadFile } from 'antd'
import type { AxiosRequestConfig } from 'axios'
import { api, errorMessage } from '@/lib/api'
import { PageHeading, Panel } from '@/components/common'
import GitConfigModal from '@/components/GitConfigModal'
import { useAuth } from '@/store/auth'
import type { GitConfig, Integration, ScanTask } from '@/types'

const ecosystems = [
  { value: 'java', label: 'Java' },
  { value: 'python', label: 'Python' },
  { value: 'php', label: 'PHP' },
  { value: 'go', label: 'Go' },
  { value: 'npm', label: 'Node.js (npm / yarn / pnpm)' },
  { value: 'rust', label: 'Rust (Cargo)' },
  { value: 'nuget', label: '.NET (NuGet)' },
  { value: 'cpp', label: 'C / C++ (Conan / vcpkg / CMake)' },
]
const providerLabels: Record<string, string> = { osv: 'OSV.dev', ghsa: 'GitHub Advisory (GHSA)', snyk: 'Snyk' }

export default function TaskCreatePage() {
  const { message } = AntdApp.useApp()
  const [sourceType, setSourceType] = useState('UPLOAD')
  const [fileList, setFileList] = useState<UploadFile[]>([])
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [gitModal, setGitModal] = useState(false)
  const [gitSelectOpen, setGitSelectOpen] = useState(false)
  const [progress, setProgress] = useState(0)
  const [form] = Form.useForm()
  const navigate = useNavigate()
  const canIntegrate = useAuth((state) => state.permissions.includes('integration:manage'))
  const canWriteGit = useAuth((state) => state.permissions.includes('git_config:write'))
  const gitConfigs = useQuery({ queryKey: ['git-configs'], queryFn: () => api<GitConfig[]>({ url: '/git-configs' }) })
  const integrations = useQuery({
    queryKey: ['integrations', canIntegrate ? 'manage' : 'available'],
    queryFn: () => api<Integration[]>({ url: canIntegrate ? '/integrations' : '/integrations/available' }),
  })
  const create = useMutation({
    mutationFn: (request: AxiosRequestConfig) => api<ScanTask>(request),
    onSuccess: (task) => {
      message.success(task.status === 'QUEUED' ? '任务已创建，扫描已开始' : '任务已保存')
      navigate(`/tasks/${task.id}`)
    },
    onError: (error) => message.error(errorMessage(error)),
  })

  const submit = async (autoStart: boolean) => {
    if (create.isPending) return
    try {
      const values = await form.validateFields()
      const enabledProviders = integrations.data?.filter((item) => item.enabled).map((item) => item.provider_key).filter((key) => !['llm', 'proxy'].includes(key)) ?? []
      if (!enabledProviders.length) throw new Error('没有已启用的漏洞情报源，请先联系管理员完成集成配置')
      let request: AxiosRequestConfig
      if (sourceType === 'UPLOAD') {
        if (!selectedFile) throw new Error('请选择一个源码压缩包')
        const data = new FormData()
        data.append('file', selectedFile, selectedFile.name)
        data.append('name', String(values.name ?? ''))
        data.append('ecosystems', JSON.stringify(values.ecosystems))
        data.append('vuln_providers', JSON.stringify(enabledProviders))
        data.append('enable_ai_triage', String(values.enable_ai_triage ?? false))
        data.append('auto_start', String(autoStart))
        request = {
          method: 'POST', url: '/tasks', data, timeout: 0,
          onUploadProgress: (event) => setProgress(event.total ? Math.round(event.loaded * 100 / event.total) : 0),
        }
      } else {
        request = { method: 'POST', url: '/tasks/git', data: { ...values, vuln_providers: enabledProviders, auto_start: autoStart } }
      }
      create.mutate(request)
    } catch (error) {
      message.error(errorMessage(error))
    }
  }

  const testGit = async () => {
    try {
      const values = await form.validateFields(['git_url', 'git_config_id'])
      const result = await api<{ branches: string[] }>({ method: 'POST', url: '/git-configs/test', data: { git_url: values.git_url, git_config_id: values.git_config_id ?? null } })
      if (!result.branches.length) {
        message.warning('连接成功，但远端没有可扫描的分支')
        return
      }
      form.setFieldValue('git_branch', result.branches.includes('main') ? 'main' : result.branches[0])
      message.success(`连接成功，已读取 ${result.branches.length} 个分支`)
    } catch (error) {
      message.error(errorMessage(error))
    }
  }

  return <>
    <PageHeading title="新建扫描任务" description="扫描过程将安全获取源码、解析锁文件、匹配漏洞并按需进行 AI 可达性初筛。" />
    <Form form={form} layout="vertical" initialValues={{ git_branch: 'main', ecosystems: ecosystems.map((item) => item.value), enable_ai_triage: false }}>
      <Panel>
        <Tabs activeKey={sourceType} onChange={setSourceType} items={[
          {
            key: 'UPLOAD',
            label: <span><CloudUploadOutlined /> 上传扫描包</span>,
            children: <>
              <Form.Item name="name" label="任务名称（可选）" rules={[{ max: 255 }]}>
                <Input placeholder="不填写时使用源码包文件名" />
              </Form.Item>
              <Upload.Dragger
                accept=".zip,.tar.gz,.tgz,.jar,.war,.ear"
                maxCount={1}
                fileList={fileList}
                beforeUpload={(file) => {
                  if (file.size > 200 * 1024 * 1024) {
                    message.error('源码包不能超过 200 MB')
                    return Upload.LIST_IGNORE
                  }
                  setSelectedFile(file)
                  setFileList([{ uid: file.uid, name: file.name, size: file.size, type: file.type, originFileObj: file }])
                  setProgress(0)
                  return false
                }}
                onRemove={() => {
                  setSelectedFile(null)
                  setFileList([])
                  setProgress(0)
                }}
              >
                <p className="ant-upload-drag-icon"><InboxOutlined /></p>
                <p className="ant-upload-text">点击或拖拽源码包到此区域</p>
                <p className="ant-upload-hint">支持 .zip、.tar.gz、.tgz、.jar、.war、.ear，最大 200 MB；服务端会检查路径穿越、符号链接、嵌套深度与解压上限。</p>
              </Upload.Dragger>
              {create.isPending && progress > 0 && <Progress className="mt-4" percent={progress} status={progress === 100 ? 'active' : 'normal'} />}
            </>,
          },
          {
            key: 'GIT',
            label: <span><BranchesOutlined /> Git 仓库扫描</span>,
            children: <div className="mx-auto max-w-2xl">
              <Form.Item name="name" label="任务名称（可选）"><Input placeholder="不填写时使用仓库名称" /></Form.Item>
              <Form.Item name="git_url" label="仓库地址" rules={[{ required: true, message: '请输入 Git 仓库地址' }, { pattern: /^(https?:\/\/|ssh:\/\/|[\w.-]+@[\w.-]+:)/, message: '仅支持 HTTP(S)、SSH Git 地址' }]}>
                <Input placeholder="https://git.example.com/team/project.git" />
              </Form.Item>
              <div className="grid gap-4 sm:grid-cols-2">
                <Form.Item name="git_config_id" label="Git 认证配置">
                  <Select
                    allowClear
                    placeholder="公开仓库无需凭证"
                    open={gitSelectOpen}
                    onOpenChange={setGitSelectOpen}
                    loading={gitConfigs.isLoading}
                    options={gitConfigs.data?.map((config) => ({ value: config.id, label: `${config.name} · ${config.auth_type}` }))}
                    popupRender={(menu) => <>{menu}{canWriteGit && <Button type="text" block icon={<PlusOutlined />} onMouseDown={(event) => event.preventDefault()} onClick={(event) => { event.preventDefault(); event.stopPropagation(); setGitSelectOpen(false); setGitModal(true) }}>新建 Git 凭证</Button>}</>}
                  />
                </Form.Item>
                <Form.Item name="git_branch" label="分支名称" rules={[{ required: true, message: '请输入分支' }]}><Input placeholder="main" /></Form.Item>
              </div>
              <Button disabled={!canWriteGit} onClick={testGit}>测试连接并拉取分支</Button>
              {!canWriteGit && <div className="mt-2 text-xs text-slate-400">当前账号没有凭证测试权限，可选择已有凭证或直接创建任务。</div>}
            </div>,
          },
        ]} />
      </Panel>
      <Panel className="mt-5" title="扫描配置">
        <Form.Item name="ecosystems" label="扫描语言生态" rules={[{ required: true, message: '至少选择一种语言生态' }]}>
          <Checkbox.Group className="grid gap-3 sm:grid-cols-3 lg:grid-cols-5" options={ecosystems} />
        </Form.Item>
        <Form.Item label="漏洞情报源" required>
          <Alert type="info" showIcon message="使用已启用的情报源" description={<div className="mt-2 flex flex-wrap gap-2">
            {integrations.isLoading ? '正在读取…' : integrations.data?.filter((item) => !['llm', 'proxy'].includes(item.provider_key)).map((item) => <Checkbox key={item.provider_key} checked={item.enabled} disabled>{providerLabels[item.provider_key]}{!item.enabled && '（未启用）'}</Checkbox>)}
            {canIntegrate && <Button size="small" type="link" onClick={() => navigate('/settings/integrations')}>管理集成</Button>}
          </div>} />
        </Form.Item>
        <Form.Item label="AI Agent 自动初筛">
          <div className="ai-toggle">
            <SafetyCertificateOutlined />
            <div className="flex-1">
              <div className="text-sm font-semibold text-purple-950">开启高危漏洞 AI 自动研判</div>
              <div className="mt-1 text-xs text-purple-700">对最多 10 项严重 / 高危命中进行代码可达性初筛，结论不替代人工审计；须先启用 LLM 集成。</div>
            </div>
            <Form.Item name="enable_ai_triage" valuePropName="checked" noStyle><Switch /></Form.Item>
          </div>
        </Form.Item>
      </Panel>
      <div className="mt-5 flex flex-wrap justify-end gap-2">
        <Button disabled={create.isPending} onClick={() => navigate('/tasks')}>取消</Button>
        <Button disabled={create.isPending} loading={create.isPending} onClick={() => submit(false)}>仅保存任务</Button>
        <Button type="primary" disabled={create.isPending} loading={create.isPending} onClick={() => submit(true)}>保存并立即开始扫描</Button>
      </div>
    </Form>
    <GitConfigModal open={gitModal} onClose={() => setGitModal(false)} onSaved={(config) => { if (config) form.setFieldValue('git_config_id', config.id) }} />
  </>
}
