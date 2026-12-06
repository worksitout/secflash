// Browser entry: loads the self-hosted fonts and the theme, then mounts the React app into #root.
// Uses: React, @fontsource packages, src/lib/theme.ts, lib/staleBuild, src/App.tsx, demo/install
// (demo build only).
// Used by: index.html.
import '@fontsource/plus-jakarta-sans/800.css'
import '@fontsource/space-grotesk/400.css'
import '@fontsource/space-grotesk/500.css'
import '@fontsource/space-grotesk/600.css'
import '@fontsource/jetbrains-mono/400.css'
import '@fontsource/jetbrains-mono/500.css'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'
import { reloadOnStaleBuild } from './lib/staleBuild.ts'
import { initTheme } from './lib/theme.ts'

async function start() {
  // Vite drops this branch from the real build, so no install ships the demo or its data.
  if (import.meta.env.MODE === 'demo') (await import('./demo/install')).installDemo()
  reloadOnStaleBuild()
  initTheme()
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  )
}

void start()
