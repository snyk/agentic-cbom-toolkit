import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Background,
  BackgroundVariant,
  MiniMap,
  Panel,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type Edge,
  type NodeMouseHandler,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { ChevronDown, CircleHelp, Maximize, Minus, OctagonX, Plus, RefreshCw } from 'lucide-react'
import { algorithmsBeneath, cryptoLibsIn, descendants, formatRelative, rolesOf, shortDigest, type CbomData, type TreeNode } from './model'
import { stackedView } from './stacks'
import { OUTCOME_LABEL, scenarioImpact, scenarioMatches, type Scenario, type ScenarioImpact } from './scenario'
import { useCboms, useScenarios } from './store'
import {
  COLUMN_GAP,
  FONT_CHIP,
  FONT_TOGGLE,
  textWidth,
  computeTreeLayout,
  resetTextMeasurements,
  scenarioBusX,
  scenarioNodePosition,
} from './layout'
import { ScenarioEdge, type ScenarioEdgeType } from './ScenarioEdge'
import { CbomNode, OUTCOME_ICON, STACK_LAYER_OFFSET, type CbomNodeType } from './CbomNode'
import { ScenarioNode, type ScenarioNodeType } from './ScenarioNode'
import { CbomDetailPanel } from './CbomDetailPanel'
import { ScenarioDetailPanel } from './ScenarioDetailPanel'
import './chrome.css'
import './cbom.css'

const nodeTypes = { cbom: CbomNode, scenario: ScenarioNode }
const edgeTypes = { scenarioBus: ScenarioEdge }

/** Id of the scenario node; tree ids always start with "<kind>:". */
const SCENARIO_NODE_ID = '@scenario'
const SCENARIO_COLOR = '#ff6467'
/** Room for the two layers behind a stack's front pill. */
const STACK_INSET = 2 * STACK_LAYER_OFFSET
/** A stack's front card has room for a title, a summary and a roles line. */
const STACK_EXTRA_HEIGHT = 17

const PANEL_MARGIN = 16
const PANEL_MIN_WIDTH = 640
const FIT_PADDING = { top: '96px', right: '48px', bottom: '48px', left: '48px' } as const
/** Trees smaller than this start fully expanded; larger ones are expanded down to EXPAND_DEPTH. */
const EXPAND_ALL_BELOW = 150
const EXPAND_DEPTH = 3

/** Bumps whenever web fonts finish loading, after dropping text measured with fallback fonts. */
function useFontsVersion(): number {
  const [version, setVersion] = useState(0)
  useEffect(() => {
    let live = true
    const bump = () => {
      if (!live) return
      resetTextMeasurements()
      setVersion((v) => v + 1)
    }
    document.fonts.ready.then(bump)
    document.fonts.addEventListener('loadingdone', bump)
    return () => {
      live = false
      document.fonts.removeEventListener('loadingdone', bump)
    }
  }, [])
  return version
}

/** Ids to collapse by default among `nodes`. */
function defaultCollapsed(nodes: TreeNode[], total: number): string[] {
  if (total < EXPAND_ALL_BELOW) return []
  return nodes.filter((n) => n.depth >= EXPAND_DEPTH && n.children.length > 0).map((n) => n.id)
}

function toggled(ids: Set<string>, id: string): Set<string> {
  const next = new Set(ids)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  return next
}

/** `ids` without the collapsed ancestors of `t`, or `ids` itself when none is collapsed. */
function withAncestorsExpanded(ids: Set<string>, t: TreeNode): Set<string> {
  const hidden: string[] = []
  for (let p = t.parent; p; p = p.parent) if (ids.has(p.id)) hidden.push(p.id)
  return hidden.length ? new Set([...ids].filter((c) => !hidden.includes(c))) : ids
}

/** Whether the scenario can be survived by reconfiguration, or fails outright somewhere. */
function OutcomeSummary({ impact }: { impact: ScenarioImpact }) {
  const points = [...impact.decisionPoints.values()]
  const failing = points.filter((p) => p.outcome === 'failure')
  if (points.length === 0) return null
  const outcome = failing.length ? 'failure' : 'reconfigure'
  const Icon = OUTCOME_ICON[outcome]
  return (
    <div className={`cbom-outcome-summary cbom-outcome-text ${outcome}`}>
      <Icon size={13} />
      <span>
        {failing.length
          ? `${failing.length} of ${points.length} decision point${points.length === 1 ? '' : 's'} with no alternative`
          : `Fallback available at all ${points.length} decision point${points.length === 1 ? '' : 's'}`}
      </span>
    </div>
  )
}

function ScenarioSummary({ impact }: { impact: ScenarioImpact }) {
  const { file } = impact.scenario
  const a = impact.impactedAlgorithms.length
  const p = impact.impacted.length
  if (p > 0) {
    return (
      <>
        <div className="cbom-scenario-summary exposed">
          {file.name}: {a} algorithm{a === 1 ? '' : 's'} affected on {p} path{p === 1 ? '' : 's'}
          {impact.roleCounts.length > 0 && (
            <span className="cbom-scenario-roles">
              {' · '}
              {impact.roleCounts.map(([role, n]) => `${role} ${n}`).join(', ')}
            </span>
          )}
        </div>
        <OutcomeSummary impact={impact} />
      </>
    )
  }
  const unreachable = impact.unreachableAlgorithms.map((u) => u.name)
  return (
    <div className="cbom-scenario-summary not-exposed">
      {file.name}: Not exposed, {impact.hits.length ? 'no matching algorithm is reachable' : 'no algorithm matches'}
      {unreachable.length > 0 && (
        <span className="cbom-scenario-unreachable"> · matches only in unreachable paths: {unreachable.join(', ')}</span>
      )}
    </div>
  )
}

interface TreeProps {
  data: CbomData
  scenario: Scenario | null
}

function Tree({ data, scenario }: TreeProps) {
  const { file, root, byId } = data
  // The user's expand state. While a scenario is selected, a copy with the impacted paths expanded
  // takes over, so clearing the scenario restores this one untouched.
  const [collapsed, setCollapsed] = useState(() => {
    const all = descendants(root)
    return new Set(defaultCollapsed(all, all.length))
  })
  const impact = useMemo(() => (scenario ? scenarioImpact(root, scenario) : null), [root, scenario])
  const [scenarioCollapsed, setScenarioCollapsed] = useState<{ impact: ScenarioImpact; ids: Set<string> } | null>(
    null,
  )
  if (impact && scenarioCollapsed?.impact !== impact) {
    // A reload of the same scenario or tree keeps what the user toggled since selecting it.
    const sameScenario = scenarioCollapsed?.impact.scenario.id === impact.scenario.id
    const base = sameScenario ? scenarioCollapsed!.ids : collapsed
    setScenarioCollapsed({ impact, ids: new Set([...base].filter((id) => byId.has(id) && !impact.onPath.has(id))) })
  } else if (!impact && scenarioCollapsed) setScenarioCollapsed(null)
  const activeCollapsed = (impact && scenarioCollapsed?.ids) || collapsed
  const scenarioActive = impact !== null
  const [selectedId, setSelectedId] = useState<string | null>(null)
  // A fresh object per request, so selecting the same node again re-centers it.
  const [centerRequest, setCenterRequest] = useState<{ id: string } | null>(null)
  const centered = useRef<{ id: string } | null>(null)
  const { zoomIn, zoomOut, fitView, setCenter, getZoom } = useReactFlow()
  const containerRef = useRef<HTMLDivElement>(null)

  // Hot-reloaded data arrives as a new tree; keep expand state and selection by id, and apply the
  // default expansion only to nodes that were not there before. The viewport is left alone.
  const [appliedRoot, setAppliedRoot] = useState(root)
  if (appliedRoot !== root) {
    const before = new Set(descendants(appliedRoot).map((n) => n.id))
    const all = descendants(root)
    const added = all.filter((n) => !before.has(n.id))
    setAppliedRoot(root)
    setCollapsed((prev) => new Set([...[...prev].filter((id) => byId.has(id)), ...defaultCollapsed(added, all.length)]))
    if (selectedId && selectedId !== SCENARIO_NODE_ID && !byId.has(selectedId)) setSelectedId(null)
  }

  /** Applies `update` to whichever expand state is active. */
  const updateCollapsed = useCallback(
    (update: (ids: Set<string>) => Set<string>) => {
      if (scenarioActive) setScenarioCollapsed((prev) => prev && { ...prev, ids: update(prev.ids) })
      else setCollapsed(update)
    },
    [scenarioActive],
  )

  const toggle = useCallback((id: string) => updateCollapsed((prev) => toggled(prev, id)), [updateCollapsed])

  // Parents whose stacked algorithm leaves are shown one by one, by parent id (survives reloads).
  const [expandedStacks, setExpandedStacks] = useState<Set<string>>(() => new Set())
  const setStackExpanded = useCallback(
    (parentId: string, expanded: boolean) =>
      setExpandedStacks((prev) => (prev.has(parentId) === expanded ? prev : toggled(prev, parentId))),
    [],
  )

  // With a scenario, only matching algorithm leaves are drawn; every other node stays for context.
  // Large groups of algorithm leaves are drawn as one stack until expanded.
  const view = useMemo(
    () =>
      stackedView(
        (t) => (impact ? t.children.filter((c) => c.node.kind !== 'algorithm' || impact.hitIds.has(c.id)) : t.children),
        expandedStacks,
        impact !== null,
      ),
    [impact, expandedStacks],
  )
  const { childrenOf } = view
  const viewNode = useCallback((id: string) => byId.get(id) ?? view.stacks.get(id)?.tree, [byId, view])
  /** Algorithms a stack node stands for, or just the node itself. */
  const membersOf = useCallback((t: TreeNode) => view.stacks.get(t.id)?.members ?? [t], [view])

  /** Toggle count: what expanding shows, counting each stacked algorithm. */
  const childCountOf = useCallback(
    (t: TreeNode) => childrenOf(t).reduce((n, c) => n + membersOf(c).length, 0),
    [childrenOf, membersOf],
  )
  const onPathOf = useCallback(
    (t: TreeNode) => !!impact && membersOf(t).some((m) => impact.onPath.has(m.id)),
    [impact, membersOf],
  )
  /** Worst outcome among the node (or the stack's members). */
  const outcomeOf = useCallback(
    (t: TreeNode) => {
      if (!impact) return undefined
      const outcomes = membersOf(t).map((m) => impact.outcomes.get(m.id))
      return outcomes.includes('failure') ? 'failure' : outcomes.includes('reconfigure') ? 'reconfigure' : undefined
    },
    [impact, membersOf],
  )
  const rolesShownOf = useCallback(
    (t: TreeNode) => (impact && impact.hitIds.has(membersOf(t)[0].id) ? rolesOf(membersOf(t)) : []),
    [impact, membersOf],
  )

  // Node widths come from measured text; lay out again once the web fonts replace the fallback.
  const fontsVersion = useFontsVersion()
  const layout = useMemo(() => {
    void fontsVersion
    // Flex gap, border, padding and content of the small controls (see .cbom-outcome and .cbom-node-toggle).
    const control = (label: string, icon: number, font = FONT_TOGGLE) =>
      8 + 2 + 12 + (label ? Math.ceil(textWidth(label, font)) + 2 : 0) + icon + (label && icon ? 4 : 0)
    return computeTreeLayout(root, activeCollapsed, {
      childrenOf,
      childCountOf,
      // A scenario lines up its hits in one column, so their edges to the scenario node share a bus.
      alignLeaves: impact !== null,
      sublinesOf: (t) => {
        const roles = rolesShownOf(t).join(' · ')
        const summary = view.stacks.get(t.id)?.summary
        return [summary, roles].filter((l): l is string => !!l)
      },
      extraWidthOf: (t) => {
        const outcome = outcomeOf(t)
        let w = outcome ? control(OUTCOME_LABEL[outcome], 12, FONT_CHIP) : 0
        if (view.stacks.has(t.id)) w += STACK_INSET + control('', 12)
        if (view.showLessAt.has(t.id)) w += control('Show less', 0)
        return w
      },
      // A stack is as tall as a two-line node, plus the layers behind it.
      extraHeightOf: (t) => (view.stacks.has(t.id) ? STACK_EXTRA_HEIGHT + STACK_INSET : 0),
    })
  }, [
    root,
    activeCollapsed,
    childrenOf,
    childCountOf,
    impact,
    view,
    outcomeOf,
    rolesShownOf,
    fontsVersion,
  ])
  const { boxes } = layout

  const nodes = useMemo<(CbomNodeType | ScenarioNodeType)[]>(() => {
    const treeNodes: (CbomNodeType | ScenarioNodeType)[] = [...boxes].map(([id, { x, y, width, height, lines }]) => {
      const tree = viewNode(id)!
      const stack = view.stacks.get(id)
      const showLessParent = view.showLessAt.get(id)
      return {
        id,
        type: 'cbom',
        position: { x, y },
        selected: id === selectedId,
        draggable: false,
        data: {
          tree,
          width,
          height,
          wrapped: lines > 1,
          childCount: childCountOf(tree),
          collapsed: activeCollapsed.has(id),
          onToggle: toggle,
          roles: rolesShownOf(tree),
          outcome: outcomeOf(tree),
          scenario: !impact ? undefined : onPathOf(tree) ? 'path' : tree.node.kind === 'algorithm' ? undefined : 'dim',
          stack: stack && {
            count: stack.members.length,
            summary: stack.summary,
            names: stack.members.map((m) => m.node.name),
            onExpand: () => setStackExpanded(stack.parent.id, true),
          },
          onShowLess: showLessParent ? () => setStackExpanded(showLessParent, false) : undefined,
        },
      }
    })
    if (!impact) return treeNodes
    return [
      ...treeNodes,
      {
        id: SCENARIO_NODE_ID,
        type: 'scenario',
        position: scenarioNodePosition(
          layout,
          [...boxes.keys()].filter((id) => onPathOf(viewNode(id)!) && viewNode(id)!.node.kind === 'algorithm'),
        ),
        selected: selectedId === SCENARIO_NODE_ID,
        draggable: false,
        data: { impact },
      },
    ]
  }, [
    boxes,
    layout,
    view,
    viewNode,
    childCountOf,
    activeCollapsed,
    selectedId,
    toggle,
    rolesShownOf,
    outcomeOf,
    onPathOf,
    setStackExpanded,
    impact,
  ])

  const edges = useMemo<Edge[]>(() => {
    const treeEdges: Edge[] = [...boxes].flatMap(([id, box]) => {
      const tree = viewNode(id)!
      if (!tree.parent) return []
      const role = !impact ? '' : onPathOf(tree) ? ' scenario-path' : ' scenario-dim'
      // Leaves pulled into the aligned column sit far right of their parent: step down right after
      // the parent, as between neighboring columns, then run straight across.
      const parent = boxes.get(tree.parent.id)!
      const span = box.x - (parent.x + parent.width)
      const stepPosition = span > COLUMN_GAP ? COLUMN_GAP / 2 / span : 0.5
      return [
        {
          id: `${tree.parent.id}->${tree.id}`,
          source: tree.parent.id,
          target: tree.id,
          type: 'smoothstep',
          pathOptions: { borderRadius: 8, stepPosition },
          className: `cbom-edge reach-${tree.reachability}${role}`,
          zIndex: role === ' scenario-path' ? 1 : 0,
          focusable: false,
        },
      ]
    })
    if (!impact) return treeEdges
    const busX = scenarioBusX(layout)
    // Every drawn hit leaf or stack of hits has one edge into the bus.
    const hitEdges: ScenarioEdgeType[] = [...boxes.keys()]
      .map((id) => viewNode(id)!)
      .filter((t) => t.node.kind === 'algorithm')
      .map((t) => {
        const impacted = onPathOf(t)
        return {
          id: `${t.id}->${SCENARIO_NODE_ID}`,
          source: t.id,
          target: SCENARIO_NODE_ID,
          type: 'scenarioBus',
          data: { busX },
          className: `cbom-edge cbom-scenario-edge reach-${t.reachability}${impacted ? ' scenario-path' : ''}`,
          zIndex: impacted ? 1 : 0,
          focusable: false,
        }
      })
    return [...treeEdges, ...hitEdges]
  }, [boxes, layout, viewNode, onPathOf, impact])

  // Fit the view to the new tree after switching scenario (the initial view is fitted by ReactFlow).
  const scenarioKey = scenario?.id ?? null
  const fittedFor = useRef(scenarioKey)
  useEffect(() => {
    if (fittedFor.current === scenarioKey) return
    fittedFor.current = scenarioKey
    fitView({ padding: FIT_PADDING, duration: 400 })
  }, [scenarioKey, fitView])

  // Center a node once it is laid out; selecting a hidden node expands its ancestors first.
  useEffect(() => {
    if (!centerRequest || centered.current === centerRequest) return
    const p = boxes.get(centerRequest.id)
    if (!p) return
    centered.current = centerRequest
    const zoom = getZoom()
    // Center the node in the part of the graph the detail panel leaves visible (mirrors .detail-panel sizing).
    const width = containerRef.current?.clientWidth ?? 0
    const covered = Math.max(width / 2 - PANEL_MARGIN, PANEL_MIN_WIDTH) + PANEL_MARGIN
    setCenter(p.x + p.width / 2 + covered / 2 / zoom, p.y + p.height / 2, { zoom, duration: 450 })
  }, [centerRequest, boxes, getZoom, setCenter])

  const select = useCallback(
    (id: string) => {
      const t = byId.get(id)
      if (!t) return
      setSelectedId(id)
      updateCollapsed((prev) => withAncestorsExpanded(prev, t))
      // An algorithm inside a stack is only drawn once its group is expanded.
      if (t.node.kind === 'algorithm' && t.parent) setStackExpanded(t.parent.id, true)
      setCenterRequest({ id })
    },
    [byId, updateCollapsed, setStackExpanded],
  )

  // A stack opens its parent's details, which list every algorithm in the group.
  const onNodeClick = useCallback<NodeMouseHandler<CbomNodeType | ScenarioNodeType>>(
    (_, node) =>
      node.id === SCENARIO_NODE_ID
        ? setSelectedId(SCENARIO_NODE_ID)
        : select(view.stacks.get(node.id)?.parent.id ?? node.id),
    [select, view],
  )

  // Drop a selection the new scenario hides: its own node, or an algorithm it does not match.
  const [shownScenario, setShownScenario] = useState(scenario)
  if (shownScenario !== scenario) {
    setShownScenario(scenario)
    const t = selectedId ? byId.get(selectedId) : undefined
    if (selectedId === SCENARIO_NODE_ID || (t?.node.kind === 'algorithm' && scenario && !scenarioMatches(scenario, t.node)))
      setSelectedId(null)
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setSelectedId(null)
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const counts = useMemo(() => {
    const algorithms = algorithmsBeneath(root)
    return {
      reachable: algorithms.filter((a) => a.reachability === 'reachable').length,
      conditional: algorithms.filter((a) => a.reachability === 'conditional').length,
      uncertain: descendants(root).filter((t) => t.node.uncertainty?.length).length,
    }
  }, [root])
  const libs = useMemo(() => cryptoLibsIn(root), [root])
  // The scan panel starts as a one-line header; details and legends open on demand.
  const [headerOpen, setHeaderOpen] = useState(false)

  const selected = selectedId ? byId.get(selectedId) : undefined
  const scenarioSelected = selectedId === SCENARIO_NODE_ID && impact

  return (
    <div className="cbom-graph" ref={containerRef}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        onNodeClick={onNodeClick}
        onPaneClick={() => setSelectedId(null)}
        nodesConnectable={false}
        nodesDraggable={false}
        edgesFocusable={false}
        fitView
        fitViewOptions={{ padding: FIT_PADDING }}
        minZoom={0.1}
        maxZoom={2.5}
        forceColorMode="dark"
      >
        <Background variant={BackgroundVariant.Dots} gap={20} size={1.2} color="#3f3f46" />

        <Panel position="top-left" className={`graph-header cbom-header${headerOpen ? ' open' : ''}`}>
          <button
            type="button"
            className="cbom-header-toggle"
            aria-expanded={headerOpen}
            aria-label={headerOpen ? 'Hide scan details' : 'Show scan details'}
            onClick={() => setHeaderOpen((o) => !o)}
          >
            <span className="graph-title">{data.name}</span>
            <span className="graph-meta cbom-header-counts">
              {counts.reachable} reachable
              {counts.conditional > 0 && <span className="cbom-meta-conditional"> · {counts.conditional} conditional</span>}
              {counts.uncertain > 0 && <span className="cbom-meta-uncertain"> · {counts.uncertain} uncertain</span>}
            </span>
            <ChevronDown size={14} className="cbom-header-chevron" />
          </button>
          {impact && <ScenarioSummary impact={impact} />}
          {headerOpen && (
            <div className="cbom-header-details">
              <div className="cbom-image" title={file.image}>
                {file.image}
              </div>
              <div className="graph-meta">
                {[file.digest && shortDigest(file.digest), file.platform].filter(Boolean).join(' · ')}
                {file.generated && (
                  <>
                    {(file.digest || file.platform) && ' · '}
                    generated {formatRelative(file.generated)}
                    {file.agent && ` by ${file.agent}`}
                  </>
                )}
              </div>
          {file.summary && <p className="cbom-summary">{file.summary}</p>}
          {file.limitations && file.limitations.length > 0 && (
            <div className="cbom-limitations">
              <h4>
                <CircleHelp size={12} strokeWidth={2} />
                Limitations
              </h4>
              <ul>
                {file.limitations.map((l, i) => (
                  <li key={i}>{l}</li>
                ))}
              </ul>
            </div>
          )}
          <ul className="graph-legend">
            <li>
              <span className="cbom-legend-chip algorithm" />
              Algorithm
            </li>
            <li>
              <span className="cbom-legend-chip conditional" />
              Conditional
            </li>
            <li>
              <span className="cbom-legend-chip unreachable" />
              Unreachable
            </li>
            {counts.uncertain > 0 && (
              <li>
                <CircleHelp size={12} strokeWidth={2} className="cbom-legend-uncertain" />
                Uncertain
              </li>
            )}
            {impact && (
              <>
                <li>
                  <span className="legend-swatch" style={{ background: SCENARIO_COLOR }} />
                  Impact path
                </li>
                <li>
                  <OctagonX size={12} className="cbom-legend-outcome failure" />
                  {OUTCOME_LABEL.failure}
                </li>
                <li>
                  <RefreshCw size={12} className="cbom-legend-outcome reconfigure" />
                  {OUTCOME_LABEL.reconfigure}
                </li>
              </>
            )}
          </ul>
          {libs.length > 0 && (
            <ul className="graph-legend">
              {libs.map((l) => (
                <li key={l.id}>
                  <span className="cbom-legend-chip lib" style={{ borderColor: l.color, background: `${l.color}33` }} />
                  {l.label}
                </li>
              ))}
            </ul>
          )}
            </div>
          )}
        </Panel>

        <Panel position="bottom-left" className="graph-controls">
          <button type="button" aria-label="Zoom in" onClick={() => zoomIn({ duration: 200 })}>
            <Plus size={16} />
          </button>
          <button type="button" aria-label="Zoom out" onClick={() => zoomOut({ duration: 200 })}>
            <Minus size={16} />
          </button>
          <button type="button" aria-label="Fit view" onClick={() => fitView({ padding: FIT_PADDING, duration: 400 })}>
            <Maximize size={14} />
          </button>
        </Panel>

        <MiniMap
          position="bottom-left"
          className="graph-minimap"
          pannable
          zoomable
          nodeColor={(n) => {
            if (n.id === selectedId) return '#cbabee'
            if (n.id === SCENARIO_NODE_ID) return impact?.impacted.length ? SCENARIO_COLOR : '#52525c'
            if ((n as CbomNodeType).data.scenario === 'path') return SCENARIO_COLOR
            return (n as CbomNodeType).data.tree.node.kind === 'algorithm' ? '#5b4778' : '#52525c'
          }}
          nodeBorderRadius={8}
          maskColor="rgba(9, 9, 11, 0.6)"
        />
      </ReactFlow>

      {scenarioSelected ? (
        <ScenarioDetailPanel
          key={impact.scenario.id}
          impact={impact}
          onClose={() => setSelectedId(null)}
          onSelect={select}
        />
      ) : (
        selected && (
          <CbomDetailPanel
            key={selected.id}
            tree={selected}
            impact={impact}
            onClose={() => setSelectedId(null)}
            onSelect={select}
          />
        )
      )}
    </div>
  )
}

/** Renders the scan called `name` (the first one when unknown); the sidebar picks it. */
export function CbomTree({ name, scenarioId }: { name: string | null; scenarioId: string | null }) {
  const cboms = useCboms()
  const scenarios = useScenarios()
  const data = cboms.find((c) => c.name === name) ?? cboms[0]

  if (!data) {
    return (
      <div className="cbom-empty">
        No reachable CBOMs yet. Add files as <code>data/images/&lt;name&gt;.json</code>.
      </div>
    )
  }

  return (
    <ReactFlowProvider key={data.name}>
      <Tree
        data={data}
        scenario={scenarios.find((s) => s.id === scenarioId) ?? null}
      />
    </ReactFlowProvider>
  )
}
