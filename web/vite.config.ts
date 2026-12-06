// Vite config for the SecFlash dashboard: React, Tailwind, the "@" alias, the /api proxy (plus the
// MCP sign-in discovery files at /.well-known/oauth-*) and vitest. Mode "docs" builds the public
// docs instead (docs.html, src/docs-site), written as dist-docs/index.html.
// Uses: @vitejs/plugin-react, @tailwindcss/vite. Used by: `pnpm dev`, `pnpm build`, `pnpm test`,
// `pnpm build:docs`. VITE_API_PROXY points at the api (http://api:8000 in docker-compose.dev.yml).
/// <reference types="vitest/config" />
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { renameSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig, type Plugin } from 'vite'

/** The public docs: docs.html is the entry; the dev server answers every page with it, and the
    build writes it as index.html, so the website serves it at /docs/. */
function publicDocs(): Plugin {
  let outDir = ''
  return {
    name: 'secflash-public-docs',
    configResolved(config) {
      outDir = join(config.root, config.build.outDir)
    },
    configureServer(server) {
      server.middlewares.use((req, _res, next) => {
        const page = req.headers.accept?.includes('text/html') && !req.url?.includes('.')
        if (page) req.url = `${server.config.base}docs.html`
        next()
      })
    },
    closeBundle() {
      renameSync(join(outDir, 'docs.html'), join(outDir, 'index.html'))
    },
  }
}

export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss(), ...(mode === 'docs' ? [publicDocs()] : [])],
  ...(mode === 'docs' && {
    build: { rollupOptions: { input: fileURLToPath(new URL('./docs.html', import.meta.url)) } },
  }),
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  server: {
    // The dev worker's Chromium loads the dashboard as http://web:5173 to make a report PDF.
    allowedHosts: ['web'],
    proxy: {
      '/api': { target: process.env.VITE_API_PROXY ?? 'http://localhost:8000', changeOrigin: false },
      // The MCP sign-in's discovery files live at the root, not under /api.
      '/.well-known/oauth-': {
        target: process.env.VITE_API_PROXY ?? 'http://localhost:8000',
        changeOrigin: false,
      },
    },
  },
  test: {
    globals: true,
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    css: false,
    // Multi-step user-event tests run past vitest's 5 s default when the whole suite (or pytest)
    // loads the machine; they pass alone. 20 s ends those flakes without hiding a real hang.
    testTimeout: 20_000,
  },
}))
