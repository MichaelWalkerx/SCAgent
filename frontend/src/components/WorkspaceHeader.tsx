import type { ReactNode } from 'react'

export type WorkspaceTab = { key: string; label: string }

type Props = {
  title: string
  description: string
  tabs: WorkspaceTab[]
  value: string
  onChange: (key: string) => void
  extra?: ReactNode
}

export default function WorkspaceHeader({ title, description, tabs, value, onChange, extra }: Props) {
  return <div className="workspace-head">
    <div className="workspace-heading"><h2>{title}</h2><p>{description}</p></div>
    <div className="workspace-head-side">
      <div className="workspace-tabs" role="tablist" aria-label={`${title}子页面`}>
        {tabs.map((tab) => <button key={tab.key} type="button" role="tab" aria-selected={value === tab.key} className={`workspace-tab ${value === tab.key ? 'active' : ''}`} onClick={() => onChange(tab.key)}>{tab.label}</button>)}
      </div>
      {extra && <div className="workspace-extra">{extra}</div>}
    </div>
  </div>
}
