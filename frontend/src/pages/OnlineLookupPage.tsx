import { useState } from 'react'
import { App as AntdApp, Alert, Button, Card, Checkbox, Empty, Form, Input, Select, Spin, Table, Tabs, Tag } from 'antd'
import type { ColumnsType } from 'antd/es/table'
import { CheckCircleOutlined, GithubOutlined, GlobalOutlined, SafetyCertificateOutlined, SearchOutlined } from '@ant-design/icons'
import { useMutation } from '@tanstack/react-query'
import { api, errorMessage } from '@/lib/api'
import { AIPanel, CopyText, PageHeading, Panel, SeverityTag } from '@/components/common'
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

const columns: ColumnsType<MatchedVulnerability> = [
  { title: '漏洞编号', dataIndex: 'vuln_id', width: 190, render: (value: string) => <CopyText text={value} /> },
  { title: '标题', dataIndex: 'title', ellipsis: true },
  { title: '严重等级', dataIndex: 'severity', width: 100, render: (value: string) => <SeverityTag value={value} /> },
  { title: 'CVSS', dataIndex: 'cvss_score', width: 80, render: (value?: number) => value ?? '—' },
  { title: '受影响范围', dataIndex: 'affected_range', width: 180, render: (value: string) => value || '查看公告' },
  { title: '修复版本', dataIndex: 'fixed_version', width: 140, render: (value: string) => <span className="font-medium text-emerald-600">{value || '查看公告'}</span> },
]

const providerNames: Record<string, string> = { osv: 'OSV.dev', ghsa: 'GitHub Advisory', snyk: 'Snyk' }
const providerOptions = [
  { value: 'osv', label: <span className="provider-option-copy"><GlobalOutlined className="provider-option-icon" /><span className="provider-option-text"><strong>OSV.dev</strong><small>开源漏洞库</small></span></span> },
  { value: 'ghsa', label: <span className="provider-option-copy"><GithubOutlined className="provider-option-icon" /><span className="provider-option-text"><strong>GitHub Advisory</strong><small>GitHub 安全公告</small></span></span> },
  { value: 'snyk', label: <span className="provider-option-copy"><SafetyCertificateOutlined className="provider-option-icon" /><span className="provider-option-text"><strong>Snyk</strong><small>商业漏洞情报</small></span></span> },
]

export default function OnlineLookupPage() {
  const [result, setResult] = useState<LookupResult | null>(null)
  const [form] = Form.useForm()
  const { message } = AntdApp.useApp()
  const lookup = useMutation({
    mutationFn: (values: Omit<LookupValues, 'input_mode'>) => api<LookupResult>({ method: 'POST', url: '/vulnerabilities/online-lookup', data: values }),
    onSuccess: (data) => {
      setResult(data)
      if (!data.merged.length) message.info('已启用的情报源未返回该精确版本的漏洞')
    },
    onError: (error) => message.error(errorMessage(error)),
  })
  const submit = ({ input_mode, ...values }: LookupValues) => {
    if (input_mode === 'purl') lookup.mutate({ purl: values.purl, providers: values.providers })
    else lookup.mutate(values)
  }
  const providerEntries = result ? Object.entries(result.by_provider) : []
  const successfulProviders = providerEntries.filter(([, source]) => source.success).length
  const submitButton = <Button type="primary" htmlType="submit" size="large" className="lookup-submit" icon={<SearchOutlined />} loading={lookup.isPending}>实时查询</Button>

  return (
    <div className="lookup-page">
      <PageHeading title="在线漏洞情报查询" description="按精确版本实时对比外部漏洞情报，结果仅用于当前查询，不写入扫描任务。" extra={<Tag className="lookup-live-tag" icon={<GlobalOutlined />}>实时多源情报</Tag>} />
      <section className="lookup-query-card" aria-label="漏洞查询条件">
        <div className="lookup-query-head">
          <div className="lookup-query-heading"><span className="lookup-query-icon"><SearchOutlined /></span><div><h3>查询组件风险</h3><p>输入组件信息或标准 PURL，选择一个或多个情报源开始查询。</p></div></div>
          <span className="lookup-no-persist"><SafetyCertificateOutlined />不生成扫描任务</span>
        </div>
        <Form form={form} layout="vertical" className="lookup-form" initialValues={{ input_mode: 'package', ecosystem: 'npm', package: 'lodash', version: '4.17.20', providers: ['osv', 'ghsa'] }} onFinish={submit}>
          <Form.Item name="input_mode" noStyle>
            <Form.Item noStyle shouldUpdate={(previous, current) => previous.input_mode !== current.input_mode}>
              {({ getFieldValue }) => (
                <Tabs
                  className="lookup-tabs"
                  activeKey={getFieldValue('input_mode')}
                  onChange={(key) => form.setFieldValue('input_mode', key)}
                  items={[
                    {
                      key: 'package',
                      label: '按组件信息查询',
                      children: <div className="lookup-package-fields">
                        <Form.Item name="ecosystem" label="语言生态" rules={[{ required: true, message: '请选择语言生态' }]}>
                          <Select size="large" options={[{ value: 'npm', label: 'npm' }, { value: 'java', label: 'Maven' }, { value: 'python', label: 'PyPI' }, { value: 'php', label: 'Composer' }, { value: 'go', label: 'Go' }]} />
                        </Form.Item>
                        <Form.Item name="package" label="包名" rules={[{ required: true, message: '请输入包名' }]}>
                          <Input size="large" placeholder="lodash 或 @scope/package" />
                        </Form.Item>
                        <Form.Item name="version" label="精确版本" rules={[{ required: true, message: '请输入精确版本' }]}>
                          <Input size="large" placeholder="4.17.20" />
                        </Form.Item>
                        <div className="lookup-submit-wrap">{submitButton}</div>
                      </div>,
                    },
                    {
                      key: 'purl',
                      label: '按标准 PURL 查询',
                      children: <div className="lookup-purl-fields">
                        <Form.Item name="purl" label="Package URL" rules={[{ required: true, message: '请输入包含精确版本的 PURL' }]}>
                          <Input size="large" className="font-mono-code" placeholder="pkg:npm/lodash@4.17.20" />
                        </Form.Item>
                        <div className="lookup-submit-wrap">{submitButton}</div>
                      </div>,
                    },
                  ]}
                />
              )}
            </Form.Item>
          </Form.Item>
          <div className="lookup-provider-section">
            <Form.Item className="provider-field" name="providers" label="选择情报源" rules={[{ required: true, message: '至少选择一个情报源' }]}>
              <Checkbox.Group className="provider-options" options={providerOptions} />
            </Form.Item>
          </div>
          <div className="lookup-form-note"><SafetyCertificateOutlined /><span>查询通过服务端安全发起，凭证不会暴露到浏览器。</span><span>支持 npm、Maven、PyPI、Composer 和 Go</span></div>
        </Form>
      </section>

      {lookup.isPending && <div className="lookup-loading" role="status"><Spin /><div><strong>正在连接情报源</strong><p>实时查询通常需要数秒，请稍候。</p></div></div>}
      {lookup.isError && <Alert className="lookup-error" type="error" showIcon message="本次查询未完成" description={errorMessage(lookup.error)} action={<Button onClick={() => form.submit()}>重新查询</Button>} />}
      {!result && !lookup.isPending && !lookup.isError && <section className="lookup-placeholder">
        <span className="lookup-placeholder-icon"><GlobalOutlined /></span>
        <div><h3>从一个精确版本开始</h3><p>查询后将在这里展示风险概览、跨源归并结果和各情报源原始记录。</p><div className="lookup-capabilities"><span><CheckCircleOutlined />多源交叉验证</span><span><CheckCircleOutlined />影响范围对比</span><span><CheckCircleOutlined />修复版本建议</span></div></div>
      </section>}

      {result && <section className="lookup-results" aria-label="漏洞查询结果">
        <div className="lookup-result-summary">
          <div className="lookup-result-summary-main">
            <span className="lookup-result-icon"><GlobalOutlined /></span>
            <div className="lookup-result-component"><h3>{result.component.name}<span>@{result.component.version}</span><Tag>{result.component.ecosystem}</Tag></h3><CopyText text={result.purl} /></div>
            <div className="lookup-result-metrics"><div><strong>{result.merged.length}</strong><span>归并漏洞</span></div><div><strong>{successfulProviders}/{providerEntries.length}</strong><span>情报源可用</span></div></div>
          </div>
          {result.warnings.length > 0 && <Alert className="lookup-warning" type="warning" showIcon message="部分情报源未参与或查询失败" description={<ul className="lookup-warning-list">{result.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul>} />}
        </div>

        <Panel className="lookup-merged-panel" title={<div className="lookup-panel-title"><h3>跨源归并结果</h3><p>合并相同漏洞，保留更保守的严重等级和可用修复版本。</p></div>} extra={<Tag color="blue">{result.merged.length} 条记录</Tag>}>
          {result.merged.length > 0 ? <Table rowKey="vuln_id" dataSource={result.merged} columns={columns} scroll={{ x: 1000 }} pagination={false} /> : <div className="lookup-no-findings"><CheckCircleOutlined /><div><strong>当前情报源未返回漏洞</strong><p>仅代表所选情报源未命中该精确版本，不代表组件绝对安全。</p></div></div>}
        </Panel>

        <section aria-label="各情报源原始结果">
          <div className="lookup-section-heading"><h3>各情报源原始结果</h3><p>保留各源的独立判断，便于核对差异和定位异常。</p></div>
          <div className="provider-results">{providerEntries.map(([key, source]) => (
            <Card key={key} className="provider-result-card" title={<div className="provider-result-title"><span>{providerNames[key] ?? key.toUpperCase()}</span><Tag color={source.success ? 'success' : 'error'}>{source.success ? `${source.vulnerabilities.length} 条命中` : '查询失败'}</Tag></div>}>
              {source.error && <Alert type="error" showIcon message="该情报源暂不可用" description={source.error} />}
              {source.vulnerabilities.length > 0 ? <Table rowKey="vuln_id" size="small" dataSource={source.vulnerabilities} columns={columns.slice(0, 3)} scroll={{ x: 480 }} pagination={false} /> : <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={source.success ? '无漏洞命中' : '暂无可展示结果'} />}
            </Card>
          ))}</div>
        </section>
        <AIPanel title="结果使用提示">多源漏洞情报在影响范围、别名和严重度上可能不同。归并结果保留最保守的严重等级与可用修复版本；请打开官方公告复核后再决定升级或风险接受。</AIPanel>
      </section>}
    </div>
  )
}
