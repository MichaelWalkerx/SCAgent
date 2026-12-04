import { Input, Tree } from 'antd'
import type { TreeDataNode } from 'antd'
import { SearchOutlined } from '@ant-design/icons'
import { useMemo, useState } from 'react'
import type { Department } from '@/types'

export default function DepartmentTree({ departments, selected, onSelect }: { departments: Department[]; selected?: number; onSelect: (id?: number) => void }) {
  const [keyword, setKeyword] = useState('')
  const nodes = useMemo(() => {
    const convert = (items: Department[]): TreeDataNode[] => items.filter((item) => !keyword || item.name.includes(keyword) || item.code.toLowerCase().includes(keyword.toLowerCase())).map((item) => ({ key: item.id, title: <span>{item.name} <span className="text-xs text-slate-400">{item.code}</span></span>, children: convert(item.children ?? []) }))
    return convert(departments)
  }, [departments, keyword])
  return <div><Input allowClear prefix={<SearchOutlined />} placeholder="搜索部门名称或编码" className="mb-3" onChange={(event) => setKeyword(event.target.value)} /><Tree showLine blockNode defaultExpandAll selectedKeys={selected ? [selected] : []} treeData={nodes} onSelect={(keys) => onSelect(keys[0] as number | undefined)} /></div>
}
