import { useEffect, useState } from 'react'
import { Container, House, PanelLeft } from 'lucide-react'
import { CbomTree } from './cbom/CbomTree'
import { ScenarioPicker } from './cbom/ScenarioPicker'
import { useScenarioParam } from './cbom/scenarioParam'
import { useCboms, useScenarios } from './cbom/store'
import { Home } from './home/Home'

// The selected scan lives in the hash (#/<name>; empty for Home); the scenario stays in ?scenario=.
function nameFromHash(): string {
  return decodeURIComponent(window.location.hash.slice(2).split('?')[0])
}

function App() {
  const cboms = useCboms()
  const scenarios = useScenarios()
  const [scenarioId, setScenarioId] = useScenarioParam()
  const [collapsed, setCollapsed] = useState(false)
  const [hashName, setHashName] = useState(nameFromHash)

  useEffect(() => {
    const onHash = () => setHashName(nameFromHash())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  // An empty or unknown name opens Home, which lists every scan.
  const current = cboms.find((c) => c.name === hashName)

  return (
    <div className="app">
      <aside className={collapsed ? 'sidebar collapsed' : 'sidebar'}>
        <div className="sidebar-header">
          {!collapsed && <span className="brand">Crypto Analysis Toolkit</span>}
          <button
            type="button"
            className="icon-button"
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-expanded={!collapsed}
            onClick={() => setCollapsed((c) => !c)}
          >
            <PanelLeft size={16} />
          </button>
        </div>

        <nav className="nav">
          <a href="#/" className={current ? 'nav-item' : 'nav-item active'} title={collapsed ? 'Home' : undefined}>
            <House size={16} />
            {!collapsed && 'Home'}
          </a>
          {!collapsed && cboms.length > 0 && <div className="nav-section">Scans</div>}
          {cboms.map(({ name, file }) => (
            <a
              key={name}
              href={`#/${encodeURIComponent(name)}`}
              className={current?.name === name ? 'nav-item active' : 'nav-item'}
              title={collapsed ? name : file.image}
            >
              <Container size={16} />
              {!collapsed && <span className="nav-label">{name}</span>}
            </a>
          ))}
        </nav>
      </aside>

      <div className="main">
        <header className="topbar">
          <span className="topbar-title">{current?.name ?? 'Home'}</span>
          {current && (
            <ScenarioPicker
              scenarios={scenarios}
              value={scenarios.find((s) => s.id === scenarioId) ?? null}
              onChange={setScenarioId}
            />
          )}
        </header>
        {current ? (
          <main className="content flush">
            <CbomTree name={current.name} scenarioId={scenarioId} />
          </main>
        ) : (
          <main className="content">
            <Home />
          </main>
        )}
      </div>
    </div>
  )
}

export default App
