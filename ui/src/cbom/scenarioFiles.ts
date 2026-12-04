// Every data/scenarios/<name>.json file, keyed by path. Kept apart from cbomFiles.ts so each
// store reloads on its own.
export const scenarioFiles = import.meta.glob<unknown>('@data/scenarios/*.json', { eager: true, import: 'default' })
