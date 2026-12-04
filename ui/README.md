# CryptoBOM viewer

A Vite and React app that renders the CBOM scans in `../data/images/` as reachability trees and overlays the compromise scenarios in `../data/scenarios/`. See the [repository README](../README.md) for screenshots and how to create scans.

## Running

From the repository root, `make ui` installs dependencies and opens the dev server. Inside this folder:

```sh
npm install
npm run dev       # dev server with live reload of data/
npm run build     # type-check and production build into dist/
npm run preview   # serve the production build
npm run lint      # oxlint
```

## Data loading

The viewer has no backend. `src/cbom/cbomFiles.ts` and `src/cbom/scenarioFiles.ts` import every JSON file under `data/images/` and `data/scenarios/` at build time through the `@data` alias defined in `vite.config.ts`. During development a small Vite plugin watches the whole `data/` folder, so a scan written by the `scan-image-cbom` skill appears without a restart. Each file is validated when it loads, and the last valid version is kept so a half-written file never blanks the view.

Production builds bundle every scan present in `data/images/`, including Git-ignored ones. Build from a checkout that only holds data approved for publication.

The file formats are documented in [data/README.md](../data/README.md), with schemas in `data/cbom.schema.json` and `data/scenarios/scenario.schema.json`.

## URLs

The selected scan is stored in the hash (`#/<scan-name>`) and the selected scenario in the query string (`?scenario=<file-stem>`), so views can be reloaded and shared. An empty or unknown scan name opens the home page listing all scans.

## Source layout

| Path | Purpose |
|------|---------|
| `src/App.tsx` | Sidebar, routing between home and a scan |
| `src/home/` | Home page listing all scans |
| `src/cbom/model.ts` | CBOM file types, validation, and tree building |
| `src/cbom/scenario.ts` | Scenario file types and matching against algorithm leaves |
| `src/cbom/store.ts` | Validated, live-reloading stores for scans and scenarios |
| `src/cbom/layout.ts` | Tree layout (d3-hierarchy) and node sizing |
| `src/cbom/stacks.ts` | Collapses many algorithm leaves under one parent into a stacked node |
| `src/cbom/CbomTree.tsx` | React Flow canvas for a scan, with or without a scenario |
| `src/cbom/*DetailPanel.tsx` | Side panels for node evidence and scenario impact |
| `src/cbom/ScenarioPicker.tsx` | Scenario selection |
| `src/styles/` | Design tokens and shared layout CSS |
