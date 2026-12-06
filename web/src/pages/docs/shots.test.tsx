// Tests for the docs screenshots: the shot list (shots.json) is well formed, every route is one the
// app's router has (read from App.tsx with the TypeScript parser), every page it names exists and
// shows the shot, every shot a page shows is listed with both theme files on disk, and a docs block
// renders its shots as a lazy image per theme. No screenshots are taken here.
// Uses: vitest, @testing-library/react, react-router (matchPath), typescript, content,
// DocsArticle, shots.json and App.tsx (read as text). Used by: `pnpm test`.
/// <reference types="node" />
import { render, screen } from '@testing-library/react'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { MemoryRouter, matchPath } from 'react-router'
import ts from 'typescript'
import { describe, expect, it } from 'vitest'
import { DOC_PAGES, type DocPage, pageShots } from './content'
import { DocsArticle } from './DocsArticle'

interface Shot {
  id: string
  route: string
  window: [number, number]
  wait: string
  usedBy: string[]
}

const WEB = process.cwd()
const { shots } = JSON.parse(
  readFileSync(join(WEB, 'src', 'pages', 'docs', 'shots.json'), 'utf8'),
) as { shots: Shot[] }
const SHOT_DIR = join(WEB, 'public', 'docs', 'shots')

/** Every full path in App.tsx's route table, nested paths joined, catch-alls left out. */
function appRoutes(): string[] {
  const file = join(WEB, 'src', 'App.tsx')
  const source = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true)
  const out: string[] = []
  const pathOf = (attrs: ts.JsxAttributes) => {
    for (const a of attrs.properties) {
      if (ts.isJsxAttribute(a) && a.name.getText() === 'path' && a.initializer) {
        if (ts.isStringLiteral(a.initializer)) return a.initializer.text
      }
    }
    return null
  }
  const join2 = (base: string, path: string | null) =>
    path === null ? base : path.startsWith('/') ? path : `${base.replace(/\/$/, '')}/${path}`
  const walk = (node: ts.Node, base: string) => {
    if (ts.isJsxSelfClosingElement(node) && node.tagName.getText() === 'Route') {
      const path = pathOf(node.attributes)
      out.push(join2(base, path))
      return
    }
    if (ts.isJsxElement(node) && node.openingElement.tagName.getText() === 'Route') {
      const full = join2(base, pathOf(node.openingElement.attributes))
      out.push(full)
      node.children.forEach((c) => walk(c, full))
      return
    }
    ts.forEachChild(node, (c) => walk(c, base))
  }
  walk(source, '/')
  return [...new Set(out)].filter((p) => !p.includes('*'))
}

describe('shots.json', () => {
  it('has unique ids and every field a shot needs', () => {
    const ids = shots.map((s) => s.id)
    expect(new Set(ids).size).toBe(ids.length)
    for (const s of shots) {
      expect(s.id).toMatch(/^[a-z0-9-]+$/)
      expect(s.route.startsWith('/')).toBe(true)
      expect(s.wait).toBeTruthy()
      // Desktop only: the app shows "Desktop only" below 1024px.
      expect(s.window[0]).toBeGreaterThanOrEqual(1024)
      expect(s.window[1]).toBeGreaterThan(0)
      expect(s.usedBy.length).toBeGreaterThan(0)
    }
  })

  it('only uses routes the app has', () => {
    const routes = appRoutes()
    expect(routes).toContain('/apps/:id/visuals')
    for (const s of shots) {
      const path = s.route.split(/[?#]/)[0]
      const hit = routes.some((r) => matchPath({ path: r, end: true }, path))
      expect(hit, `${s.id}: ${path} is not a route in App.tsx`).toBe(true)
    }
  })

  it('names only docs pages that exist and show the shot', () => {
    for (const s of shots) {
      for (const pageId of s.usedBy) {
        const page = DOC_PAGES.find((p) => p.id === pageId)
        expect(page, `${s.id}: no docs page "${pageId}"`).toBeDefined()
        const shown = pageShots(page!).some((x) => x.id === s.id)
        expect(shown, `${s.id}: page "${pageId}" doesn't show it`).toBe(true)
      }
    }
  })
})

describe('shots on docs pages', () => {
  const used = DOC_PAGES.flatMap((page) => pageShots(page).map((shot) => ({ page: page.id, shot })))

  it('are listed, with this page in usedBy, and real alt text', () => {
    expect(used.length).toBeGreaterThan(0)
    for (const { page, shot } of used) {
      const entry = shots.find((s) => s.id === shot.id)
      expect(entry, `${page}: shot "${shot.id}" is not in shots.json`).toBeDefined()
      expect(entry!.usedBy).toContain(page)
      expect(shot.alt.length).toBeGreaterThan(30)
      expect(shot.alt).not.toMatch(/screenshot|image of|picture of/i)
    }
  })

  it('have a light and a dark file, each under 260 KB', () => {
    for (const { shot } of used) {
      for (const theme of ['light', 'dark']) {
        const file = join(SHOT_DIR, `${shot.id}.${theme}.webp`)
        expect(existsSync(file), `missing ${shot.id}.${theme}.webp`).toBe(true)
        expect(statSync(file).size).toBeLessThan(260 * 1024)
      }
    }
  })
})

describe('the shot block', () => {
  const page: DocPage = {
    id: 'test',
    label: 'Test page',
    summary: 'A page with one screenshot.',
    blocks: [
      {
        id: 'one',
        title: 'One',
        level: 2,
        paras: ['Open the pop-up.'],
        shots: [
          {
            id: 'add-app',
            alt: 'The Add app pop-up with five choices.',
            caption: 'Repo zip takes code that is not on GitHub.',
          },
        ],
      },
    ],
  }

  it('renders one lazy image per theme, at twice the size, with the caption', () => {
    render(
      <MemoryRouter>
        <DocsArticle page={page} />
      </MemoryRouter>,
    )
    const imgs = screen.getAllByRole('img', { name: 'The Add app pop-up with five choices.' })
    expect(imgs.map((i) => i.getAttribute('data-theme-shot'))).toEqual(['dark', 'light'])
    for (const img of imgs) {
      const theme = img.getAttribute('data-theme-shot')
      expect(img.getAttribute('src')).toBe(`/docs/shots/add-app.${theme}.webp`)
      expect(img.getAttribute('srcset')).toBe(`/docs/shots/add-app.${theme}.webp 2x`)
      expect(img.getAttribute('loading')).toBe('lazy')
    }
    // The light one is hidden until <html> says light, the dark one hides then.
    expect(imgs[0].className).toContain('in-data-[theme=light]:hidden')
    expect(imgs[1].className).toMatch(/\bhidden\b.*in-data-\[theme=light\]:block/)
    expect(screen.getByText('Repo zip takes code that is not on GitHub.').tagName).toBe(
      'FIGCAPTION',
    )
  })
})
