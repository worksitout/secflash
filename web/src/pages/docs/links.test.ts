// Every way into the docs resolves: links between docs pages ([words](/docs/page#id)), glossary
// links ([[word]]), every docs address written anywhere in the app's code or the API's texts, the
// old addresses of pages that moved (/docs/<old id> and the anchors the app used), and every
// redirect's target. "Resolves" means the page exists and so does the anchor, straight away or
// after content/redirects sends it on.
// Uses: content, content/glossary, content/redirects, the web/src, api, core and worker files (read
// as text), vitest. Used by: vitest.
/// <reference types="node" />
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, expect, it } from 'vitest'
import { DOC_PAGES, docHas, pageStrings } from './content'
import { glossaryEntry } from './content/glossary'
import { ANCHOR_MOVES, PAGE_MOVES, docRedirect } from './content/redirects'
import { HOST_BLOCK_PAGE } from './content/scanning'

/** Whether /docs/<page>#<anchor> lands somewhere real, following one redirect. */
function resolves(page: string, anchor = ''): boolean {
  const moved = docRedirect(page, anchor, docHas)
  if (!moved) return docHas(page, anchor || undefined)
  const [p, a] = moved.replace('/docs/', '').split('#')
  return docHas(p, a)
}

const LINK = /\[[^\]]+\]\(\/docs\/([a-z0-9-]+)(?:#([A-Za-z0-9_-]+))?\)/g
const TERM = /\[\[([^\]|]+)(?:\|[^\]]+)?\]\]/g

describe('links inside the docs', () => {
  const text = DOC_PAGES.map((p) => [p.id, pageStrings(p).join('\n')] as const)

  it.each(text)('every docs link on "%s" lands on a page and heading that exist', (_id, t) => {
    const dead = [...t.matchAll(LINK)]
      .filter((m) => !docHas(m[1], m[2]))
      .map((m) => `/docs/${m[1]}${m[2] ? `#${m[2]}` : ''}`)
    expect(dead).toEqual([])
  })

  it.each(text)('every glossary word on "%s" is in the glossary', (_id, t) => {
    const missing = [...t.matchAll(TERM)].map((m) => m[1]).filter((w) => !glossaryEntry(w))
    expect(missing).toEqual([])
  })
})

/** Every file under a folder with one of the endings, test files left out. */
function files(dir: string, ends: string[]): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name)
    if (statSync(path).isDirectory())
      return name === 'node_modules' || name === '__pycache__' ? [] : files(path, ends)
    const isTest = /\.test\.|(^|[\\/])test_/.test(name)
    return ends.some((e) => name.endsWith(e)) && !isTest ? [path] : []
  })
}

describe('links from the app into the docs', () => {
  const web = join(process.cwd(), 'src')
  const root = join(process.cwd(), '..')
  const sources = [
    ...files(web, ['.ts', '.tsx']).filter((f) => !f.includes(join('pages', 'docs', 'content'))),
    ...['api', 'core', 'worker'].flatMap((d) => files(join(root, d), ['.py'])),
  ]
  // A docs address in quotes, backticks or brackets: '/docs/issues#confidence'. Screenshot files
  // (/docs/shots/) and other sites' /docs/ paths are not docs pages.
  const ADDRESS = /['"`(]\/docs\/([a-z0-9-]+)(?:#([A-Za-z0-9_-]+))?(?=['"`)\s])/g
  const found = sources.flatMap((file) =>
    [...readFileSync(file, 'utf8').matchAll(ADDRESS)]
      .filter((m) => m[1] !== 'shots')
      .map((m) => ({ file: relative(root, file), page: m[1], anchor: m[2] ?? '' })),
  )

  it('finds the links the app has', () => {
    const pages = found.map((f) => f.page)
    expect(pages).toContain('issue-codes')
    expect(pages).toContain('server-inside-checks')
    expect(pages).toContain('host-firewall-blocks')
  })

  it('every one resolves', () => {
    const dead = found
      .filter((f) => !resolves(f.page, f.anchor))
      .map((f) => `${f.file}: /docs/${f.page}${f.anchor ? `#${f.anchor}` : ''}`)
    expect(dead).toEqual([])
  })

  it('the firewall note links to a page that exists', () => {
    expect(docHas(HOST_BLOCK_PAGE)).toBe(true)
  })
})

describe('old addresses', () => {
  // Every docs page id before the docs moved into nine categories (20 November 2026).
  const OLD_PAGES = [
    'introduction',
    'quickstart',
    'install',
    'checks',
    'scope',
    'app-copies',
    'attack-scans',
    'host-firewall-blocks',
    'issues',
    'alerts',
    'threats',
    'inventory',
    'visuals',
    'schedules',
    'server-inside-checks',
    'server-first-audit',
    'server-fixes',
    'server-file-changes',
    'server-checks',
    'server-protections',
    'protections',
    'free-protections',
    're-exposure',
    'protect-web-app',
    'protect-mobile-desktop',
    'mcp',
    'pen-test-chain',
    'users-roles',
    'your-account',
    'sign-in-provider',
    'data-retention',
    'data-leaving',
    'faq',
    'issue-codes',
  ]

  it.each(OLD_PAGES)('/docs/%s still opens a page', (id) => {
    expect(resolves(id)).toBe(true)
  })

  it.each(Object.keys(ANCHOR_MOVES))(
    '/docs/%s opens its section on the page it moved to',
    (key) => {
      const [page, anchor] = key.split('#')
      expect(resolves(page, anchor)).toBe(true)
    },
  )

  it.each(Object.entries(PAGE_MOVES))('%s moves to %s, which exists', (from, to) => {
    expect(docHas(from)).toBe(false)
    const [p, a] = to.split('#')
    expect(docHas(p, a)).toBe(true)
  })
})
