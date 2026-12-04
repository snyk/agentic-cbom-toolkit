import { OUTCOME_ICON } from './CbomNode'
import { REACHABILITY_LABEL, type TreeNode } from './model'
import { OUTCOME_LABEL, type DecisionPoint, type ScenarioImpact } from './scenario'

/** "ECDSA P-256 with SHA-256, Ed25519 (conditional)". */
function namesWithReach(nodes: TreeNode[]): string {
  return nodes
    .map((n) => (n.reachability === 'reachable' ? n.node.name : `${n.node.name} (${REACHABILITY_LABEL[n.reachability].toLowerCase()})`))
    .join(', ')
}

/** Decision points beneath (and including) `t`. */
function pointsBeneath(impact: ScenarioImpact, t: TreeNode): DecisionPoint[] {
  return [...impact.decisionPoints.values()].filter((p) => {
    for (let n: TreeNode | null = p.node; n; n = n.parent) if (n === t) return true
    return false
  })
}

export function DecisionPointList({
  points,
  onSelect,
}: {
  points: DecisionPoint[]
  onSelect: (id: string) => void
}) {
  return (
    <ul className="conn-list">
      {points.map((p) => {
        const Icon = OUTCOME_ICON[p.outcome]
        return (
          <li key={p.node.id}>
            <button
              type="button"
              className="conn-item"
              title={OUTCOME_LABEL[p.outcome]}
              onClick={() => onSelect(p.node.id)}
            >
              <Icon size={14} className={`cbom-outcome-text ${p.outcome}`} />
              <span className="conn-peer">{p.node.node.name}</span>
              <span className="conn-tls cbom-point-parent">{p.node.parent?.node.name}</span>
            </button>
          </li>
        )
      })}
    </ul>
  )
}

/** What the selected scenario leaves at a node: alternatives to switch to, or none. */
export function ScenarioOutcomeSection({
  impact,
  tree,
  onSelect,
}: {
  impact: ScenarioImpact
  tree: TreeNode
  onSelect: (id: string) => void
}) {
  const outcome = impact.outcomes.get(tree.id)
  if (!outcome) return null
  const Icon = OUTCOME_ICON[outcome]
  const point = impact.decisionPoints.get(tree.id)
  const alternatives = impact.alternativesOf.get(tree.id)
  const beneath = point || alternatives ? [] : pointsBeneath(impact, tree)
  const failing = beneath.filter((p) => p.outcome === 'failure')

  return (
    <section className="detail-section">
      <h3>Under {impact.scenario.file.name}</h3>
      <p className={`cbom-outcome-line cbom-outcome-text ${outcome}`}>
        <Icon size={14} />
        {OUTCOME_LABEL[outcome]}
      </p>
      {point && (
        <ul className="cbom-outcome-roles">
          {point.roles.map((r) => (
            <li key={r.role ?? '-'}>
              <span className="cbom-outcome-role">{r.role ?? 'untagged'}</span>
              {r.alternatives.length
                ? `Fallback available: ${namesWithReach(r.alternatives)}`
                : `No alternative: every ${r.role ? `${r.role} ` : ''}option here is affected`}
            </li>
          ))}
        </ul>
      )}
      {alternatives && (
        <p className="cbom-detail-text">
          {alternatives.length
            ? `Fallback available: ${namesWithReach(alternatives)}.`
            : 'No alternative: every option next to it is affected.'}
        </p>
      )}
      {beneath.length > 0 && (
        <>
          <p className="cbom-detail-text">
            {failing.length
              ? `${failing.length} of ${beneath.length} affected decision points beneath have no alternative.`
              : `Fallback available at all ${beneath.length} affected decision points beneath.`}
          </p>
          <DecisionPointList points={failing.length ? failing : beneath} onSelect={onSelect} />
        </>
      )}
    </section>
  )
}
