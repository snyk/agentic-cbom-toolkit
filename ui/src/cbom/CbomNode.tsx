import { memo } from 'react'
import { Handle, Position, type Node, type NodeProps } from '@xyflow/react'
import {
  AppWindow,
  Binary,
  Cable,
  ChevronLeft,
  ChevronRight,
  CircleHelp,
  Container,
  Cpu,
  KeyRound,
  Library,
  OctagonX,
  Package,
  Puzzle,
  Plus,
  RefreshCw,
  type LucideIcon,
} from 'lucide-react'
import { cryptoLib, KIND_LABEL, uncertaintySummary, type NodeKind, type TreeNode } from './model'
import { OUTCOME_LABEL, type Outcome } from './scenario'
import type { CSSProperties } from 'react'

export const KIND_ICON: Record<NodeKind, LucideIcon> = {
  image: Container,
  application: AppWindow,
  package: Package,
  runtime: Cpu,
  library: Library,
  binary: Binary,
  module: Puzzle,
  protocol: Cable,
  algorithm: KeyRound,
}

export const OUTCOME_ICON: Record<Outcome, LucideIcon> = {
  failure: OctagonX,
  reconfigure: RefreshCw,
}

/** How a node relates to the selected compromise scenario, if any. */
export type ScenarioRole = 'path' | 'dim'

export interface StackData {
  /** Algorithms in the stack. */
  count: number
  /** "RSA ×8 · ECDSA ×3 · DSA". */
  summary: string
  /** Every member's name, for the tooltip. */
  names: string[]
  onExpand: () => void
}

export type CbomNodeType = Node<
  {
    tree: TreeNode
    /** Size from the layout, which measures the label. */
    width: number
    height: number
    /** The name wraps onto two lines. */
    wrapped: boolean
    /** Number on the expand toggle; 0 hides it. */
    childCount: number
    collapsed: boolean
    onToggle: (id: string) => void
    scenario?: ScenarioRole
    /** Whether the selected scenario leaves an alternative here. */
    outcome?: Outcome
    /** Roles of a leaf hit by the selected scenario, shown under its name. */
    roles?: string[]
    /** Set when this node stands for a stack of algorithm leaves. */
    stack?: StackData
    /** Set on the last leaf of an expanded stack, to stack the group again. */
    onShowLess?: () => void
  },
  'cbom'
>

/** Offset of each layer behind a stack's front card, down and right, in px. */
export const STACK_LAYER_OFFSET = 5
const STACK_LAYERS = 2

function CbomNodeImpl({ data, selected }: NodeProps<CbomNodeType>) {
  const { tree, width, height, wrapped, childCount: count, collapsed, onToggle, scenario, outcome, roles, stack } = data
  const { node, reachability } = tree
  const Icon = KIND_ICON[node.kind]
  const lib = cryptoLib(node)
  const OutcomeIcon = outcome && OUTCOME_ICON[outcome]
  const inset = stack ? STACK_LAYERS * STACK_LAYER_OFFSET : 0
  const uncertain = uncertaintySummary(node)

  const card = (
    <div
      className={`cbom-node kind-${node.kind} reach-${reachability}${lib ? ' crypto-lib' : ''}${uncertain ? ' uncertain' : ''}${scenario ? ` scenario-${scenario}` : ''}${wrapped ? ' wrapped' : ''}${stack ? ' stack-front' : ''}${selected ? ' selected' : ''}`}
      style={{ width: width - inset, height: height - inset, ...(lib && ({ '--lib-color': lib.color } as CSSProperties)) }}
      title={
        stack
          ? `${node.name}:\n${stack.names.join('\n')}`
          : `${lib ? lib.label : KIND_LABEL[node.kind]}: ${node.name}${node.version ? ` ${node.version}` : ''}` +
            (uncertain ? `\nUncertain: ${node.uncertainty!.map((u) => u.note).join(' ')}` : '')
      }
    >
      <span className="cbom-node-icon">
        <Icon size={15} strokeWidth={1.75} />
      </span>
      <span className="cbom-node-label">
        <span className="cbom-node-name">{node.name}</span>
        {node.version && <span className="cbom-node-version">{node.version}</span>}
        {stack && <span className="cbom-node-version cbom-stack-summary">{stack.summary}</span>}
        {roles && roles.length > 0 && <span className="cbom-node-version cbom-node-roles">{roles.join(' · ')}</span>}
      </span>
      {uncertain && (
        <span className="cbom-node-uncertain" aria-label={`Uncertain: ${uncertain}`}>
          <CircleHelp size={13} strokeWidth={2} />
        </span>
      )}
      {OutcomeIcon && (
        <span className={`cbom-outcome ${outcome}`}>
          <OutcomeIcon size={12} strokeWidth={2} />
          {OUTCOME_LABEL[outcome!]}
        </span>
      )}
      {stack && (
        <button
          type="button"
          className="cbom-node-toggle cbom-stack-expand nodrag"
          title={`Show all ${stack.count}`}
          aria-label={`Show all ${stack.count}`}
          onClick={(e) => {
            e.stopPropagation()
            stack.onExpand()
          }}
        >
          <Plus size={12} />
        </button>
      )}
      {data.onShowLess && (
        <button
          type="button"
          className="cbom-node-toggle cbom-stack-less nodrag"
          title="Stack this group again"
          onClick={(e) => {
            e.stopPropagation()
            data.onShowLess!()
          }}
        >
          Show less
        </button>
      )}
      {count > 0 && (
        <button
          type="button"
          className="cbom-node-toggle nodrag"
          aria-label={collapsed ? `Expand ${count} children` : `Collapse ${count} children`}
          aria-expanded={!collapsed}
          onClick={(e) => {
            e.stopPropagation()
            onToggle(tree.id)
          }}
        >
          {count}
          {collapsed ? <ChevronRight size={12} /> : <ChevronLeft size={12} />}
        </button>
      )}
      <Handle type="target" position={Position.Left} className="cbom-node-handle" isConnectable={false} />
      <Handle type="source" position={Position.Right} className="cbom-node-handle" isConnectable={false} />
    </div>
  )

  if (!stack) return card
  // Layers behind the front pill, offset down and right, so the group reads as a stack.
  return (
    <div className="cbom-stack" style={{ width, height }}>
      {Array.from({ length: STACK_LAYERS }, (_, i) => {
        const offset = (STACK_LAYERS - i) * STACK_LAYER_OFFSET
        return (
          <span
            key={i}
            className={`cbom-stack-layer reach-${reachability}${scenario ? ` scenario-${scenario}` : ''}`}
            style={{ left: offset, top: offset, width: width - inset, height: height - inset }}
          />
        )
      })}
      {card}
    </div>
  )
}

export const CbomNode = memo(CbomNodeImpl)
