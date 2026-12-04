// Every data/images/<name>.json file, keyed by path. Vite re-evaluates this module
// when a file is added, removed or edited; store.ts accepts that update.
export const cbomFiles = import.meta.glob<unknown>('@data/images/*.json', { eager: true, import: 'default' })
