import { useEffect, useRef, useState } from 'react'
import { Check, ChevronDown, FlaskConical, ShieldAlert, X } from 'lucide-react'
import './scenarioPicker.css'
import { SCENARIO_KIND_LABEL, type Scenario, type ScenarioKind } from './scenario'

interface Props {
  scenarios: Scenario[]
  value: Scenario | null
  onChange: (id: string | null) => void
}

const KIND_ORDER: ScenarioKind[] = ['quantum', 'math', 'cve', 'other']

/**
 * Topbar control for the compromise scenario: a primary "Simulate scenario" button while none is
 * active, otherwise a chip with the scenario's name. Both open a popover listing every scenario.
 */
export function ScenarioPicker({ scenarios, value, onChange }: Props) {
  const [open, setOpen] = useState(false)
  const root = useRef<HTMLDivElement>(null)

  useEffect(() => {
    if (!open) return
    const onDown = (e: PointerEvent) => !root.current?.contains(e.target as Node) && setOpen(false)
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false)
    document.addEventListener('pointerdown', onDown)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('pointerdown', onDown)
      document.removeEventListener('keydown', onKey)
    }
  }, [open])

  if (scenarios.length === 0) return null

  const pick = (id: string | null) => {
    onChange(id)
    setOpen(false)
  }

  const groups = KIND_ORDER.map((kind) => [kind, scenarios.filter((s) => (s.file.kind ?? 'other') === kind)] as const).filter(
    ([, list]) => list.length > 0,
  )

  return (
    <div className="scenario-picker" ref={root}>
      {value ? (
        <div className="scenario-active">
          <button
            type="button"
            className="scenario-active-name"
            aria-haspopup="dialog"
            aria-expanded={open}
            title={value.file.summary ?? value.file.name}
            onClick={() => setOpen((o) => !o)}
          >
            <ShieldAlert size={14} />
            <span className="scenario-active-label">{value.file.name}</span>
            <ChevronDown size={14} />
          </button>
          <button type="button" className="scenario-active-clear" aria-label="Clear scenario" onClick={() => pick(null)}>
            <X size={14} />
          </button>
        </div>
      ) : (
        <button
          type="button"
          className="scenario-simulate"
          aria-haspopup="dialog"
          aria-expanded={open}
          onClick={() => setOpen((o) => !o)}
        >
          <FlaskConical size={14} />
          Simulate scenario
        </button>
      )}

      {open && (
        <div className="scenario-popover" role="dialog" aria-label="Compromise scenarios">
          <div className="scenario-popover-title">Simulate a compromise</div>
          {groups.map(([kind, list]) => (
            <div key={kind} className="scenario-group">
              <div className="scenario-group-label">{SCENARIO_KIND_LABEL[kind]}</div>
              {list.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  className={s.id === value?.id ? 'scenario-option active' : 'scenario-option'}
                  onClick={() => pick(s.id)}
                >
                  <span className="scenario-option-text">
                    <span className="scenario-option-name">{s.file.name}</span>
                    {s.file.summary && <span className="scenario-option-summary">{s.file.summary}</span>}
                  </span>
                  {s.id === value?.id && <Check size={14} className="scenario-option-check" />}
                </button>
              ))}
            </div>
          ))}
          {value && (
            <button type="button" className="scenario-popover-clear" onClick={() => pick(null)}>
              <X size={14} />
              Clear scenario
            </button>
          )}
        </div>
      )}
    </div>
  )
}
