import { memo } from 'react'
import { Handle, Position, type Node, type NodeProps } from '@xyflow/react'
import { Atom, Bug, ShieldAlert, Sigma, type LucideIcon } from 'lucide-react'
import { impactCounts, type ScenarioImpact, type ScenarioKind } from './scenario'

export const SCENARIO_KIND_ICON: Record<ScenarioKind, LucideIcon> = {
  math: Sigma,
  quantum: Atom,
  cve: Bug,
  other: ShieldAlert,
}

export type ScenarioNodeType = Node<{ impact: ScenarioImpact }, 'scenario'>

function ScenarioNodeImpl({ data, selected }: NodeProps<ScenarioNodeType>) {
  const { impact } = data
  const { file } = impact.scenario
  const Icon = SCENARIO_KIND_ICON[file.kind ?? 'other']
  const exposed = impact.impacted.length > 0

  return (
    <div
      className={`cbom-scenario-node${exposed ? '' : ' not-exposed'}${selected ? ' selected' : ''}`}
      title={file.summary ?? file.name}
    >
      <span className="cbom-scenario-icon">
        <Icon size={18} strokeWidth={1.75} />
      </span>
      <span className="cbom-node-label">
        <span className="cbom-scenario-name">{file.name}</span>
        <span className="cbom-scenario-counts">{exposed ? impactCounts(impact) : 'Not exposed'}</span>
      </span>
      <Handle type="target" position={Position.Left} className="cbom-node-handle" isConnectable={false} />
    </div>
  )
}

export const ScenarioNode = memo(ScenarioNodeImpl)
