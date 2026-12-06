import { useState } from 'react'
import { App as AntdApp, Alert, Button, Card, Checkbox, Empty, Form, Input, Select, Spin, Tag, Typography } from 'antd'
import { CheckCircleOutlined, CopyOutlined, GlobalOutlined, SearchOutlined } from '@ant-design/icons'
import { useMutation } from '@tanstack/react-query'
import { api, errorMessage } from '@/lib/api'
import { CopyText, SeverityTag } from '@/components/common'
import WorkspaceHeader from '@/components/WorkspaceHeader'
import { Markdown } from '@/components/AIResult'
import type { MatchedVulnerability } from '@/types'

type ProviderResult = { success: boolean; error?: string; vulnerabilities: MatchedVulnerability[] }
type LookupResult = {
  purl: string
  component: { ecosystem: string; name: string; version: string }
  by_provider: Record<string, ProviderResult>
  merged: MatchedVulnerability[]
  warnings: string[]
}
type LookupValues = { input_mode: string; purl?: string; ecosystem?: string; package?: string; version?: string; providers: string[] }

const severityFilters = [
  { value: 'ALL', label: '全部' },
  { value: 'CRITICAL', label: '严重' },
  { value: 'HIGH', label: '高危' },
  { value: 'MEDIUM', label: '中危' },
  { value: 'LOW', label: '低危' },
  { value: 'UNKNOWN', label: '未知' },
]
const presets = [
  { label: 'log4j-core@2.14.1', ecosystem: 'java', package: 'org.apache.logging.log4j:log4j-core', version: '2.14.1' },
  { label: 'lodash@4.17.20', ecosystem: 'npm', package: 'lodash', version: '4.17.20' },
  { label: 'django@4.2.7', ecosystem: 'python', package: 'Django', version: '4.2.7' },
]

function compareVersions(left: string, right: string) {
  const a = left.split(/[.-]/).map((part) => Number.parseInt(part, 10) || 0)
  const b = right.split(/[.-]/).map((part) => Number.parseInt(part, 10) || 0)
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    if ((a[index] ?? 0) !== (b[index] ?? 0)) return (a[index] ?? 0) - (b[index] ?? 0)
  }
  return 0
}

function fixCommand(result: LookupResult, vulnerability: MatchedVulnerability) {
  const name = result.component.name
  const version = vulnerability.fixed_version
  if (!version) return '# 请依据官方公告选择修复版本'
  if (result.component.ecosystem === 'npm') return `npm install ${name}@${version}`
  if (result.component.ecosystem === 'python') return `pip install "${name}==${version}"`
  if (result.component.ecosystem === 'php') return `composer require ${name}:${version}`
  if (result.component.ecosystem === 'go') return `go get ${name}@${version}`
  if (result.component.ecosystem === 'cargo') return `cargo add ${name}@${version}`
  if (result.component.ecosystem === 'nuget') return `dotnet add package ${name} --version ${version}`
  if (result.component.ecosystem === 'conan') return `conan install --requires=${name}/${version}`
  return `<version>${version}</version>`
}

export default function OnlineLookupPage() {
  const [result, setResult] = useState<LookupResult | null>(null)
  const [inputMode, setInputMode] = useState('package')
  const [severityFilter, setSeverityFilter] = useState('ALL')
  const [selectedId, setSelectedId] = useState('')
  const [form] = Form.useForm()
  const { message } = AntdApp.useApp()
  const lookup = useMutation({
    mutationFn: (values: Omit<LookupValues, 'input_mode'>) => api<LookupResult>({ method: 'POST', url: '/vulnerabilities/online-lookup', data: values }),
    onSuccess: (data) => {
      setResult(data)
      setSeverityFilter('ALL')
      setSelectedId(data.merged[0]?.vuln_id ?? '')
      if (!data.merged.length) message.info('已启用的情报源未返回该精确版本的漏洞')
    },
    onError: (error) => message.error(errorMessage(error)),
  })
  const submit = ({ input_mode, ...values }: LookupValues) => {
    if (input_mode === 'purl') lookup.mutate({ purl: values.purl, providers: values.providers })
    else lookup.mutate(values)
  }
  const filtered = result?.merged.filter((item) => severityFilter === 'ALL' || item.severity === severityFilter) ?? []
  const selected = filtered.find((item) => item.vuln_id === selectedId) ?? filtered[0]
  const recommendedVersion = result?.merged.map((item) => item.fixed_version).filter(Boolean).sort(compareVersions).at(-1)

  return <div className="lookup-page">
    <WorkspaceHeader title="在线漏洞情报查询" description="统一单行检索引擎，按组件坐标或标准 PURL 对比多源情报。" tabs={[{ key: 'package', label: '按组件信息查询' }, { key: 'purl', label: '按标准 PURL 查询' }]} value={inputMode} onChange={(key) => { setInputMode(key); form.setFieldValue('input_mode', key) }} />

    <Card className="lookup-query-card-v2" styles={{ body: { padding: 20 } }}>
      <Form form={form} layout="vertical" initialValues={{ input_mode: 'package', ecosystem: 'npm', package: 'lodash', version: '4.17.20', providers: ['osv', 'ghsa'] }} onFinish={submit}>
        <Form.Item name="input_mode" hidden><Input /></Form.Item>
        {inputMode === 'package' ? <div className="lookup-fields-v2">
          <Form.Item name="ecosystem" label="语言生态" rules={[{ required: true, message: '请选择语言生态' }]}><Select size="large" options={[{ value: 'npm', label: 'Node.js (npm)' }, { value: 'java', label: 'Java (maven)' }, { value: 'python', label: 'Python (pypi)' }, { value: 'php', label: 'PHP (composer)' }, { value: 'go', label: 'Go (golang)' }, { value: 'cargo', label: 'Rust (Cargo)' }, { value: 'nuget', label: '.NET (NuGet)' }, { value: 'conan', label: 'C/C++ (Conan)' }, { value: 'generic', label: 'C/C++ (vcpkg / CMake)' }]} /></Form.Item>
          <Form.Item name="package" label="组件包名" rules={[{ required: true, message: '请输入包名' }]}><Input size="large" placeholder="如 groupId/artifactId 或 @scope/pkg" /></Form.Item>
          <Form.Item name="version" label="精确版本" rules={[{ required: true, message: '请输入精确版本' }]}><Input size="large" className="font-mono-code" placeholder="如 2.14.1" /></Form.Item>
          <Button type="primary" htmlType="submit" size="large" className="lookup-submit-v2" icon={<SearchOutlined />} loading={lookup.isPending}>实时查询</Button>
        </div> : <div className="lookup-purl-v2">
          <Form.Item name="purl" label="标准 Package URL (PURL)" rules={[{ required: true, message: '请输入包含精确版本的 PURL' }]}><Input size="large" className="font-mono-code" placeholder="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" /></Form.Item>
          <Button type="primary" htmlType="submit" size="large" className="lookup-submit-v2" icon={<SearchOutlined />} loading={lookup.isPending}>实时查询</Button>
        </div>}
        <div className="lookup-provider-strip">
          <Form.Item name="providers" noStyle rules={[{ required: true, message: '至少选择一个情报源' }]}>
            <Checkbox.Group className="provider-pills" options={[{ value: 'osv', label: 'OSV.dev' }, { value: 'ghsa', label: 'GitHub GHSA' }, { value: 'snyk', label: 'Snyk API' }]} />
          </Form.Item>
          <div className="lookup-presets"><span>快捷测试</span>{presets.map((preset) => <Button key={preset.label} size="small" type="text" onClick={() => { setInputMode('package'); form.setFieldsValue({ input_mode: 'package', ecosystem: preset.ecosystem, package: preset.package, version: preset.version }) }}>{preset.label}</Button>)}</div>
        </div>
      </Form>
    </Card>

    {lookup.isPending && <div className="lookup-loading" role="status"><Spin /><div><strong>正在连接情报源</strong><p>实时查询通常需要数秒，请稍候。</p></div></div>}
    {lookup.isError && <Alert className="lookup-error" type="error" showIcon message="本次查询未完成" description={errorMessage(lookup.error)} action={<Button onClick={() => form.submit()}>重新查询</Button>} />}
    {!result && !lookup.isPending && !lookup.isError && <section className="lookup-placeholder"><span className="lookup-placeholder-icon"><GlobalOutlined /></span><div><h3>从一个精确版本开始</h3><p>查询后在左侧选择漏洞，右侧查看完整证据与修复参考。</p><div className="lookup-capabilities"><span><CheckCircleOutlined />多源交叉验证</span><span><CheckCircleOutlined />影响范围对比</span><span><CheckCircleOutlined />修复版本建议</span></div></div></section>}

    {result && <div className="stack-20">
      <section className="lookup-summary-v2">
        <div className="lookup-coordinate"><span>查询坐标</span><CopyText text={result.purl} /><span>推荐安全版本</span><Tag color="success" className="font-mono-code">{recommendedVersion || '查看公告'}</Tag></div>
        <div className="severity-pills">{severityFilters.map((filter) => {
          const count = filter.value === 'ALL' ? result.merged.length : result.merged.filter((item) => item.severity === filter.value).length
          return <Button key={filter.value} size="small" type={severityFilter === filter.value ? 'primary' : 'default'} onClick={() => { setSeverityFilter(filter.value); setSelectedId('') }}>{filter.label} ({count})</Button>
        })}</div>
      </section>
      {result.warnings.length > 0 && <Alert type="warning" showIcon message="部分情报源未参与或查询失败" description={<ul className="lookup-warning-list">{result.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>} />}

      <div className="lookup-workspace">
        <div className="lookup-list" aria-label="漏洞结果列表">
          {filtered.length ? filtered.map((item) => <button type="button" key={item.vuln_id} className={`lookup-list-item ${selected?.vuln_id === item.vuln_id ? 'active' : ''}`} onClick={() => setSelectedId(item.vuln_id)}>
            <div className="lookup-list-top"><span className="inline-flex items-center gap-2"><SeverityTag value={item.severity} /><strong className="font-mono-code">{item.vuln_id}</strong></span><span className="font-mono-code text-xs">CVSS {item.cvss_score?.toFixed(1) ?? '—'}</span></div>
            <div className="lookup-list-title">{item.title || item.vuln_id}</div>
            <div className="lookup-list-bottom"><span>{item.source}</span><span className="text-emerald-600">修复：{item.fixed_version || '查看公告'}</span></div>
          </button>) : <Card><Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="当前筛选条件下无匹配漏洞" /></Card>}
        </div>
        <Card className="lookup-detail" aria-label="漏洞详情">
          {selected ? <>
            <div className="lookup-detail-head"><div className="inline-flex flex-wrap items-center gap-2"><SeverityTag value={selected.severity} /><strong className="font-mono-code text-base">{selected.vuln_id}</strong><span className="font-mono-code text-xs text-slate-400">CVSS {selected.cvss_score?.toFixed(1) ?? '—'}</span></div><Button icon={<CopyOutlined />} onClick={async () => { await navigator.clipboard.writeText(fixCommand(result, selected)); message.success('修复命令已复制') }}>复制修复命令</Button></div>
            <div className="lookup-detail-body">
              <section><h3>{selected.title || selected.vuln_id}</h3><div className="lookup-detail-description"><Markdown>{selected.description || '暂无漏洞描述。'}</Markdown></div></section>
              <div className="lookup-detail-facts"><div><span>受影响版本范围</span><strong className="font-mono-code">{selected.affected_range || '以公告为准'}</strong></div><div><span>推荐修复版本</span><strong className="font-mono-code text-emerald-600">{selected.fixed_version || '查看公告'}</strong></div><div><span>命中情报源</span><strong>{selected.source}</strong></div></div>
              <section><h4>快速修复参考</h4><pre className="lookup-fix-command">{fixCommand(result, selected)}</pre></section>
              {selected.references?.length > 0 && <section><h4>官方参考资料</h4><ul className="lookup-references">{selected.references.slice(0, 5).map((reference, index) => <li key={`${reference.url}-${index}`}><Typography.Link href={reference.url} target="_blank" rel="noreferrer noopener" ellipsis>{reference.url}</Typography.Link></li>)}</ul></section>}
            </div>
          </> : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="请选择左侧漏洞查看详情" />}
        </Card>
      </div>
    </div>}
  </div>
}
