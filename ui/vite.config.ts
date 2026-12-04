import { fileURLToPath } from 'node:url'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

const dataDir = fileURLToPath(new URL('../data', import.meta.url))

/**
 * Vite only watches the Vite root and files it has already loaded, so a new
 * data/images/ or data/scenarios/ file would go unnoticed until a restart. Watch
 * the whole data folder so new files reach the globs in cbomFiles.ts and scenarioFiles.ts.
 */
function watchData(): Plugin {
  return {
    name: 'watch-data',
    configureServer(server) {
      server.watcher.add(dataDir)
    },
  }
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), watchData()],
  resolve: {
    alias: { '@data': dataDir },
  },
  server: {
    // The data folder sits outside the Vite root at the repository root.
    fs: { allow: ['.', dataDir] },
  },
})
