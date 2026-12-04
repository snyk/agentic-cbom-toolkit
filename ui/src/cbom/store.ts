import { useSyncExternalStore } from 'react'
import { cbomFiles } from './cbomFiles'
import { scenarioFiles } from './scenarioFiles'
import { buildCbom, validateCbomFile, type CbomData, type CbomFile } from './model'
import { buildScenario, validateScenarioFile, type Scenario, type ScenarioFile } from './scenario'

const fileName = (path: string) => path.slice(path.lastIndexOf('/') + 1, -'.json'.length)

/**
 * Validated, live-reloading view of one folder of JSON files. Keeps the last valid content per
 * file, so a half-written file never blanks the view.
 */
function createStore<F, T>(
  folder: string,
  validate: (file: unknown) => string[],
  build: (name: string, file: F) => T,
  files: Record<string, unknown>,
) {
  const lastGood = new Map<string, F>()

  const load = (files: Record<string, unknown>): T[] => {
    for (const path of [...lastGood.keys()]) if (!(path in files)) lastGood.delete(path)

    for (const [path, data] of Object.entries(files)) {
      // The glob also matches the schema that lives next to the files.
      if (path.endsWith('.schema.json')) continue
      const problems = validate(data)
      if (problems.length === 0) lastGood.set(path, data as F)
      else {
        const fallback = lastGood.has(path) ? 'keeping its last valid version' : 'skipping it'
        console.error(`[${folder}/${fileName(path)}.json] ${fallback}:\n  ${problems.join('\n  ')}`)
      }
    }

    return [...lastGood.entries()]
      .map(([path, file]) => ({ name: fileName(path), file }))
      .sort((a, b) => a.name.localeCompare(b.name))
      .map(({ name, file }) => build(name, file))
  }

  let current = load(files)
  const listeners = new Set<() => void>()
  const subscribe = (listener: () => void) => {
    listeners.add(listener)
    return () => {
      listeners.delete(listener)
    }
  }

  return {
    use: () => useSyncExternalStore(subscribe, () => current),
    reload(files: Record<string, unknown>) {
      current = load(files)
      listeners.forEach((l) => l())
    },
  }
}

const cboms = createStore<CbomFile, CbomData>('data/images', validateCbomFile, buildCbom, cbomFiles)
const scenarios = createStore<ScenarioFile, Scenario>('data/scenarios', validateScenarioFile, buildScenario, scenarioFiles)

export function useCboms(): CbomData[] {
  return cboms.use()
}

export function useScenarios(): Scenario[] {
  return scenarios.use()
}

// Accept data updates here so they reach the tree as state updates instead of
// a page reload, which would reset zoom, pan and selection.
if (import.meta.hot) {
  import.meta.hot.accept('./cbomFiles', (mod) => mod && cboms.reload(mod.cbomFiles))
  import.meta.hot.accept('./scenarioFiles', (mod) => mod && scenarios.reload(mod.scenarioFiles))
}
