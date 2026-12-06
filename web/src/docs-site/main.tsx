// Public docs entry: loads the self-hosted fonts and the styles, follows the system's light or
// dark setting, then mounts the docs-only app into #root. No login, no API.
// Uses: React, @fontsource packages, index.css, docs-site/site.css, lib/theme, PublicDocsApp.
// Used by: docs.html (pnpm build:docs).
import '@fontsource/plus-jakarta-sans/800.css'
import '@fontsource/space-grotesk/400.css'
import '@fontsource/space-grotesk/500.css'
import '@fontsource/space-grotesk/600.css'
import '@fontsource/jetbrains-mono/400.css'
import '@fontsource/jetbrains-mono/500.css'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router'
import '../index.css'
import './site.css'
import { applyTheme } from '../lib/theme'
import { PublicDocsApp } from './PublicDocsApp'

// The website has no theme setting: the docs follow the system, and change when it does.
applyTheme('system')
window
  .matchMedia('(prefers-color-scheme: light)')
  .addEventListener('change', () => applyTheme('system'))

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter>
      <PublicDocsApp />
    </BrowserRouter>
  </StrictMode>,
)
