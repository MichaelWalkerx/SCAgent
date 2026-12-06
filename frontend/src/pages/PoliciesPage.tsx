import { useState } from 'react'
import { Select, Statistic, Table, Tabs, Tag } from 'antd'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { PageHeading, Panel, QueryState } from '@/components/common'
import type { AIUsage } from '@/types'

const policies = [
  { risk: 'STRONG_COPYLEFT', label: '强传染性协议', color: '#f04438', licenses: 'GPL-2.0、GPL-3.0、AGPL-3.0、SSPL-1.0', meaning: '闭源商业分发存在法务合规高风险，需法务复核并评估源码开放义务。' },
  { risk: 'WEAK_COPYLEFT', label: '弱传染性协议', color: '#f79009', licenses: 'LGPL-2.1、LGPL-3.0、MPL-2.0、EPL-2.0', meaning: '动态链接通常较安全，修改受许可证约束的源码时可能需要开放修改部分。' },
  { risk: 'PERMISSIVE', label: '商业友好协议', color: '#12b76a', licenses: 'MIT、Apache-2.0、BSD-2-Clause、BSD-3-Clause、ISC', meaning: '通常允许商业使用，仍须保留版权和许可证声明。' },
  { risk: 'UNKNOWN', label: '未知协议', color: '#667085', licenses: 'UNKNOWN、NOASSERTION、自定义协议', meaning: '无法自动判定义务，需人工核查组件仓库中的 LICENSE 文件。' },
]

export default function PoliciesPage() {
  const [days, setDays] = useState(30)
  const usage = useQuery({ queryKey: ['ai-usage', days], queryFn: () => api<AIUsage>({ url: '/ai/usage', params: { days } }) })
  const totals = usage.data?.totals
  return <>
    <PageHeading title="许可证合规策略与 AI 成本" description="查看内置 SPDX 风险分级规则，并按部门和日期监控模型 Token 消耗与缓存收益。" />
    <Tabs items={[
      { key: 'licenses', label: '许可证合规策略', children: <Panel><Table rowKey="risk" dataSource={policies} pagination={false} columns={[
        { title: '风险等级', width: 220, render: (_, row) => <div><Tag color={row.color}>{row.risk}</Tag><div className="mt-1 text-xs text-slate-500">{row.label}</div></div> },
        { title: '典型 SPDX 标识', dataIndex: 'licenses', width: 330 },
        { title: '商业合规含义', dataIndex: 'meaning' },
      ]} /><div className="mt-4 text-xs text-slate-500">复合表达式：A OR B 取可选方案中的最低风险；A AND B 取所有必需义务中的最高风险。未知义务不会被静默视为安全。</div></Panel> },
      { key: 'usage', label: 'AI Token 与缓存', children: <>
        <div className="mb-4 flex justify-end"><Select value={days} onChange={setDays} options={[{ value: 7, label: '最近 7 天' }, { value: 30, label: '最近 30 天' }, { value: 90, label: '最近 90 天' }]} /></div>
        <QueryState loading={usage.isLoading} error={usage.error}>
          <div className="mb-5 grid grid-cols-2 gap-4 md:grid-cols-5">
            <Panel><Statistic title="分析次数" value={totals?.analyses ?? 0} /></Panel>
            <Panel><Statistic title="缓存命中" value={totals?.cached ?? 0} /></Panel>
            <Panel><Statistic title="缓存命中率" value={(totals?.cache_hit_rate ?? 0) * 100} precision={1} suffix="%" /></Panel>
            <Panel><Statistic title="输入 Token" value={totals?.prompt_tokens ?? 0} /></Panel>
            <Panel><Statistic title="输出 Token" value={totals?.completion_tokens ?? 0} /></Panel>
          </div>
          <Panel><Table rowKey={(row) => `${row.date}-${row.dept_id}`} dataSource={usage.data?.items ?? []} pagination={{ pageSize: 20 }} columns={[
            { title: '日期', dataIndex: 'date' }, { title: '部门', dataIndex: 'department_name' }, { title: '分析次数', dataIndex: 'analyses' },
            { title: '缓存次数', dataIndex: 'cached' }, { title: '缓存命中率', dataIndex: 'cache_hit_rate', render: (value) => `${(value * 100).toFixed(1)}%` },
            { title: '输入 Token', dataIndex: 'prompt_tokens' }, { title: '输出 Token', dataIndex: 'completion_tokens' },
          ]} /></Panel>
        </QueryState>
      </> },
    ]} />
  </>
}
