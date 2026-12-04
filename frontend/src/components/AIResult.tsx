import { App as AntdApp, Button, Descriptions, Empty, Progress, Tag, Typography } from 'antd'
import { CopyOutlined } from '@ant-design/icons'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { formatTime, verdictColors, verdictNames } from '@/lib/constants'
import type { AIAnalysis, Evidence } from '@/types'

export function Markdown({ children }: { children: string }) {
  return <div className="markdown-body"><ReactMarkdown remarkPlugins={[remarkGfm]} skipHtml components={{ a: ({ href, children }) => href && /^https?:\/\//.test(href) ? <a href={href} target="_blank" rel="noreferrer noopener">{children}</a> : <span>{children}</span> }}>{children}</ReactMarkdown></div>
}
export default function AIResult({ analysis }: { analysis?: AIAnalysis | null }) {
  const { message } = AntdApp.useApp()
  if (!analysis) return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="尚未生成 AI 分析。AI 结论是基于工具证据的可达性初筛，不是完整静态调用链证明。" />
  const copyMarkdown = () => {
    const text = `## AI 风险初筛：${analysis.risk_verdict}\n\n${analysis.summary}\n\n## 修复建议\n\n${analysis.remediation_plan}`
    navigator.clipboard.writeText(text).then(() => message.success('Markdown 报告已复制')).catch(() => message.error('浏览器未允许剪贴板访问，请手动选择文本复制'))
  }
  const confidence = Math.round((analysis.confidence ?? 0) * 100)
  return <div className="space-y-4"><div className="flex flex-wrap items-center justify-between gap-2"><div><Tag color={verdictColors[analysis.risk_verdict]}>{verdictNames[analysis.risk_verdict] ?? analysis.risk_verdict}</Tag><span className="text-xs text-slate-400">{analysis.model_name}</span></div><Button size="small" icon={<CopyOutlined />} onClick={copyMarkdown}>复制 Markdown</Button></div><div><div className="mb-1 flex justify-between text-xs"><span>模型置信度（非漏洞概率）</span><span>{confidence}%</span></div><Progress percent={confidence} showInfo={false} strokeColor="#7C3AED" /></div><Markdown>{analysis.summary}</Markdown><div><h4 className="text-sm font-semibold">修复与缓解建议</h4><Markdown>{analysis.remediation_plan}</Markdown></div><div><h4 className="text-sm font-semibold">代码与依赖证据</h4>{analysis.evidence?.length ? analysis.evidence.map((evidence, index) => <EvidenceCard key={`${evidence.file}-${evidence.line}-${index}`} evidence={evidence} />) : <Typography.Text type="secondary">未提供代码证据，请结合依赖路径和人工审计复核。</Typography.Text>}</div><Descriptions size="small" column={2} items={[{ key: 'time', label: '分析时间', children: formatTime(analysis.created_at) }, { key: 'tokens', label: 'Token 用量', children: `${analysis.prompt_tokens} 输入 / ${analysis.completion_tokens} 输出` }]} /><div className="rounded bg-purple-50 p-2 text-xs text-purple-700">本报告为 AI 辅助初筛，可能存在误判。升级与风险接受决策须由研发和安全负责人复核。</div></div>
}
function EvidenceCard({ evidence }: { evidence: Evidence }) {
  return <div className="evidence-card"><div className="mb-1 flex justify-between gap-2"><Typography.Text copyable={{ text: `${evidence.file}:${evidence.line}` }} className="font-mono-code text-xs">{evidence.file}:{evidence.line}</Typography.Text></div><pre>{evidence.snippet}</pre><p className="mb-0 text-xs text-slate-500">{evidence.reason}</p></div>
}
