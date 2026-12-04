import { ExternalLink, X } from 'lucide-react'
import { AlgorithmList } from './CbomDetailPanel'
import { DecisionPointList } from './ScenarioOutcome'
import { SCENARIO_KIND_ICON } from './ScenarioNode'
import { formatClause, impactCounts, SCENARIO_KIND_LABEL, type ScenarioImpact } from './scenario'

interface Props {
  impact: ScenarioImpact
  onClose: () => void
  onSelect: (id: string) => void
}

export function ScenarioDetailPanel({ impact, onClose, onSelect }: Props) {
  const { scenario, impactedAlgorithms, unreachableAlgorithms } = impact
  const { file } = scenario
  const kind = file.kind ?? 'other'
  const Icon = SCENARIO_KIND_ICON[kind]
  const references = file.references ?? []

  const rows: [string, string | undefined][] = [
    ['Kind', SCENARIO_KIND_LABEL[kind]],
    ['Date', file.date],
    ['Exposure', impact.impacted.length ? impactCounts(impact) : 'Not exposed'],
    ['Roles', impact.roleCounts.length ? impact.roleCounts.map(([r, n]) => `${r} ${n}`).join(', ') : undefined],
  ]

  const patterns: [string, string][] = []
  if (file.match?.length) patterns.push(['Names', file.match.join('\n')])
  if (file.where?.length) patterns.push(['Tags', file.where.map(formatClause).join('\nor ')])

  return (
    <aside className="detail-panel" aria-label={`${file.name} details`}>
      <div className="detail-main">
        <header className="detail-header">
          <div className="detail-icon cbom-scenario-detail-icon">
            <Icon size={20} strokeWidth={1.75} />
          </div>
          <div className="detail-title">
            <h2 title={file.name}>{file.name}</h2>
            <span>Compromise scenario</span>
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
          {impact.decisionPoints.size > 0 && (
            <section className="detail-section">
              <h3>Decision points</h3>
              <DecisionPointList points={[...impact.decisionPoints.values()]} onSelect={onSelect} />
            </section>
          )}
        </div>
      </div>

      <section className="detail-components" aria-label="Scenario description and affected algorithms">
        <div className="cbom-detail-scroll">
          {file.summary && (
            <>
              <header className="components-header">
                <h3>Description</h3>
              </header>
              <p className="cbom-scenario-block">{file.summary}</p>
            </>
          )}

          {file.impact && (
            <>
              <header className="components-header">
                <h3>Impact</h3>
              </header>
              <p className="cbom-scenario-block">{file.impact}</p>
            </>
          )}

          {references.length > 0 && (
            <>
              <header className="components-header">
                <h3>
                  References<span> · {references.length}</span>
                </h3>
              </header>
              <ul className="conn-list cbom-scenario-block">
                {references.map((r) => (
                  <li key={r.url}>
                    <a className="conn-item" href={r.url} target="_blank" rel="noreferrer" title={r.url}>
                      <ExternalLink size={14} />
                      <span className="conn-peer">{r.title}</span>
                    </a>
                  </li>
                ))}
              </ul>
            </>
          )}

          <header className="components-header">
            <h3>
              Impacted algorithms{impactedAlgorithms.length > 0 && <span> · {impactedAlgorithms.length}</span>}
            </h3>
          </header>
          {impactedAlgorithms.length === 0 ? (
            <p className="components-empty">No matching algorithm is reachable.</p>
          ) : (
            <AlgorithmList algorithms={impactedAlgorithms} onSelect={onSelect} showRoles />
          )}

          {unreachableAlgorithms.length > 0 && (
            <>
              <header className="components-header">
                <h3>
                  Unreachable matches<span> · {unreachableAlgorithms.length}</span>
                </h3>
              </header>
              <AlgorithmList algorithms={unreachableAlgorithms} onSelect={onSelect} showRoles />
            </>
          )}

          {patterns.length > 0 && (
            <>
              <header className="components-header">
                <h3>Matching rules</h3>
              </header>
              <dl className="detail-rows cbom-scenario-block">
                {patterns.map(([label, value]) => (
                  <div key={label} className="detail-row">
                    <dt>{label}</dt>
                    <dd className="cbom-scenario-patterns">{value}</dd>
                  </div>
                ))}
              </dl>
            </>
          )}
        </div>
      </section>
    </aside>
  )
}
