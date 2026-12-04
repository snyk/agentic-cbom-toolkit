import { ChevronRight, CircleHelp, FileCode2, X } from 'lucide-react'
import {
  KIND_LABEL,
  REACHABILITY_LABEL,
  UNCERTAINTY_LABEL,
  algorithmsBeneath,
  cryptoLib,
  formatKeySize,
  rolesOf,
  type AlgorithmSummary,
  type TreeNode,
} from './model'
import { KIND_ICON } from './CbomNode'
import type { ScenarioImpact } from './scenario'
import { ScenarioOutcomeSection } from './ScenarioOutcome'

/** Algorithms deduplicated by name; clicking one selects its first occurrence. */
export function AlgorithmList({
  algorithms,
  onSelect,
  showRoles = false,
}: {
  algorithms: AlgorithmSummary[]
  onSelect: (id: string) => void
  /** Show the roles the algorithm has across its occurrences, e.g. "verify", "sign". */
  showRoles?: boolean
  /** Marks every entry as hit or spared by the selected scenario. */
  status?: 'affected' | 'safe'
}) {
  return (
    <ul className={`component-list${status ? ` cbom-status-list ${status}` : ''}`}>
      {algorithms.map((a) => (
        <li key={a.name} className="component">
          <button type="button" className="component-row" onClick={() => onSelect(a.occurrences[0].id)}>
            <ChevronRight size={14} className="component-chevron" />
            <span className="component-main">
              <span className="component-title">
                <span className="component-name">{a.name}</span>
                {a.reachability !== 'reachable' && (
                  <span className={`component-type cbom-reach-${a.reachability}`}>
                    {REACHABILITY_LABEL[a.reachability]}
                  </span>
                )}
                {showRoles &&
                  rolesOf(a.occurrences).map((r) => (
                    <span key={r} className="component-type cbom-role">
                      {r}
                    </span>
                  ))}
              </span>
              <span className="component-usage">
                {a.occurrences.map((o) => o.parent?.node.name).filter(Boolean).join(', ')}
              </span>
            </span>
            {a.occurrences.length > 1 && <span className="component-count">{a.occurrences.length} places</span>}
          </button>
        </li>
      ))}
    </ul>
  )
}

interface Props {
  tree: TreeNode
  /** The selected scenario, if any; adds what it leaves at this node. */
  impact?: ScenarioImpact | null
  onClose: () => void
  onSelect: (id: string) => void
}

export function CbomDetailPanel({ tree, impact, onClose, onSelect }: Props) {
  const { node } = tree
  const Icon = KIND_ICON[node.kind]
  const algorithms = node.kind === 'algorithm' ? [] : algorithmsBeneath(tree)
  // With a scenario selected, split the algorithms into those it hits and those it spares, so the
  // safe ones read as the options to reconfigure to.
  const isHit = (a: AlgorithmSummary) => !!impact && a.occurrences.some((o) => impact.hitIds.has(o.id))
  const affected = impact ? algorithms.filter(isHit) : []
  const safe = impact ? algorithms.filter((a) => !isHit(a)) : []
  const usableSafe = safe.filter((a) => a.reachability !== 'unreachable')
  const evidence = node.evidence ?? []
  const uncertainty = node.uncertainty ?? []
  const doubted = new Set(uncertainty.map((u) => u.aspect))
  const unsure = (aspect: keyof typeof UNCERTAINTY_LABEL, value: string | undefined) =>
    value !== undefined && doubted.has(aspect) ? `${value} (uncertain)` : value

  const ancestors: TreeNode[] = []
  for (let p = tree.parent; p; p = p.parent) ancestors.unshift(p)

  const rows: [string, string | undefined][] = [
    ['Kind', KIND_LABEL[node.kind]],
    ['Version', unsure('version', node.version)],
    ['Ecosystem', node.ecosystem],
    ['Reachability', unsure('reachability', REACHABILITY_LABEL[tree.reachability] + (node.reachability ? '' : ' (inherited)'))],
    ['Primitive', node.primitive],
    ['Family', node.family],
    ['Roles', node.roles?.length ? node.roles.join(', ') : undefined],
    ['Key size', node.keySize !== undefined ? formatKeySize(node.keySize) : undefined],
    ['Mode', node.mode],
  ]

  return (
    <aside className="detail-panel" aria-label={`${node.name} details`}>
      <div className="detail-main">
        <header className="detail-header">
          <div
            className={`detail-icon cbom-kind-${node.kind}`}
            style={cryptoLib(node) ? { color: cryptoLib(node)!.color } : undefined}
          >
            <Icon size={20} strokeWidth={1.75} />
          </div>
          <div className="detail-title">
            <h2 title={node.name}>{node.name}</h2>
            <span>
              {KIND_LABEL[node.kind]}
              {node.version && ` · ${node.version}`}
            </span>
          </div>
          <button type="button" className="icon-button" aria-label="Close details" onClick={onClose}>
            <X size={16} />
          </button>
        </header>

        <div className="detail-body">
          <dl className="detail-rows">
            {rows
              .filter((r): r is [string, string] => r[1] !== undefined)
              .map(([label, value]) => (
                <div key={label} className="detail-row">
                  <dt>{label}</dt>
                  <dd>{value}</dd>
                </div>
              ))}
          </dl>
          {node.detail && <p className="cbom-detail-text">{node.detail}</p>}

          {uncertainty.length > 0 && (
            <section className="detail-section cbom-uncertainty">
              <h3>
                <CircleHelp size={13} strokeWidth={2} />
                Uncertain
              </h3>
              <ul>
                {uncertainty.map((u, j) => (
                  <li key={j}>
                    <span className="cbom-uncertainty-aspect">{UNCERTAINTY_LABEL[u.aspect]}</span>
                    {u.note}
                  </li>
                ))}
              </ul>
            </section>
          )}

          {impact && <ScenarioOutcomeSection impact={impact} tree={tree} onSelect={onSelect} />}

          {ancestors.length > 0 && (
            <section className="detail-section">
              <h3>Path</h3>
              <ul className="conn-list">
                {ancestors.map((a) => {
                  const AIcon = KIND_ICON[a.node.kind]
                  return (
                    <li key={a.id}>
                      <button type="button" className="conn-item" onClick={() => onSelect(a.id)}>
                        <AIcon size={14} />
                        <span className="conn-peer">{a.node.name}</span>
                        {a.node.version && <span className="conn-tls">{a.node.version}</span>}
                      </button>
                    </li>
                  )
                })}
              </ul>
            </section>
          )}
        </div>
      </div>

      <section className="detail-components" aria-label="Algorithms and evidence">
        <div className="cbom-detail-scroll">
          {node.kind !== 'algorithm' && (
            <>
              <header className="components-header">
                <h3>
                  Algorithms{algorithms.length > 0 && <span> · {algorithms.length}</span>}
                </h3>
              </header>
              {algorithms.length === 0 ? (
                <p className="components-empty">No algorithms beneath this node.</p>
              ) : impact ? (
                <>
                  <p className={`cbom-reconfigure-hint ${affected.length === 0 ? 'safe' : usableSafe.length ? 'fallback' : 'none'}`}>
                    {affected.length === 0
                      ? `Nothing here is affected by ${impact.scenario.file.name}.`
                      : usableSafe.length
                        ? `Reconfigure to the ${usableSafe.length} safe option${usableSafe.length === 1 ? '' : 's'} below to avoid the ${affected.length} affected.`
                        : `No alternative: every algorithm here is affected by ${impact.scenario.file.name}.`}
                  </p>
                  {affected.length > 0 && (
                    <>
                      <h4 className="cbom-status-heading affected">Affected · {affected.length}</h4>
                      <AlgorithmList algorithms={affected} onSelect={onSelect} showRoles status="affected" />
                    </>
                  )}
                  {safe.length > 0 && (
                    <>
                      <h4 className="cbom-status-heading safe">Safe · {safe.length}</h4>
                      <AlgorithmList algorithms={safe} onSelect={onSelect} showRoles status="safe" />
                    </>
                  )}
                </>
              ) : (
                <AlgorithmList algorithms={algorithms} onSelect={onSelect} />
              )}
            </>
          )}

          <header className="components-header">
            <h3>Evidence{evidence.length > 0 && <span> · {evidence.length}</span>}</h3>
          </header>
          {evidence.length === 0 ? (
            <p className="components-empty">No evidence recorded.</p>
          ) : (
            <ul className="evidence-list cbom-evidence-list">
              {evidence.map((e, j) => (
                <li key={j}>
                  <div className="evidence-link cbom-evidence-path" title={e.path}>
                    <FileCode2 size={13} />
                    <span className="evidence-path">{e.path}</span>
                    {e.line !== undefined && <span className="evidence-lines">:{e.line}</span>}
                  </div>
                  {e.snippet && <pre className="evidence-snippet">{e.snippet}</pre>}
                  {e.note && <p className="evidence-note">{e.note}</p>}
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>
    </aside>
  )
}
