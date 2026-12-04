import { useCallback, useEffect, useState } from 'react'

// The selected scenario lives in the query string (?scenario=<file-stem>) so it survives reloads.
function scenarioFromSearch(): string | null {
  return new URLSearchParams(window.location.search).get('scenario')
}

export function useScenarioParam(): [string | null, (id: string | null) => void] {
  const [id, setId] = useState(scenarioFromSearch)
  useEffect(() => {
    const onPop = () => setId(scenarioFromSearch())
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])
  const set = useCallback((next: string | null) => {
    const params = new URLSearchParams(window.location.search)
    if (next) params.set('scenario', next)
    else params.delete('scenario')
    const qs = params.toString()
    window.history.replaceState(null, '', `${window.location.pathname}${qs ? `?${qs}` : ''}${window.location.hash}`)
    setId(next)
  }, [])
  return [id, set]
}
