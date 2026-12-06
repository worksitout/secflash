// Unit tests for the docs content and search filter: the nine categories in the plan's order,
// every page in the sidebar once and under 1,000 words, unique page and block ids (the TOC numbering
// relies on them), well-formed links, what the Protections page says, the host-firewall page
// matching the worker's fix text, and names that must match the app (alert kinds, Settings
// sections, nothing about removed screens or "not built yet" leftovers).
// Uses: content, content/scanning, lib/alertKinds, worker/jobs/host_blocks.py and
// components/sidebarNav.ts (both read as text), vitest. Used by: vitest.
/// <reference types="node" />
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { KIND_LABEL } from '@/lib/alertKinds'
import { DOC_GROUPS, DOC_PAGES, filterGroups, pageStrings, pageWords, plainText } from './content'
import { HOST_BLOCK_PAGE } from './content/scanning'

/** All the words on a page as a reader reads them, for checks on what it says. */
function pageText(id: string): string {
  const page = DOC_PAGES.find((p) => p.id === id)
  if (!page) throw new Error(`no page "${id}"`)
  return pageStrings(page).map(plainText).join('\n')
}

describe('the sidebar', () => {
  it('has the nine categories of the docs plan, in its order', () => {
    expect(DOC_GROUPS.map((g) => g.label)).toEqual([
      'Start here',
      'Scanning',
      'Reading results',
      'Watching and alerts',
      'Servers',
      'Protections',
      'Connecting and automation',
      'Running SecFlash',
      'Reference',
    ])
  })

  it('gives every category a line for the front page and at least one page', () => {
    for (const g of DOC_GROUPS) {
      expect(g.summary.length, g.label).toBeGreaterThan(10)
      expect(g.pages.length, g.label).toBeGreaterThan(0)
    }
  })

  it('has the 87 pages of the nine categories', () => {
    expect(DOC_GROUPS.map((g) => g.pages.length)).toEqual([5, 12, 14, 11, 10, 7, 10, 9, 9])
    expect(DOC_PAGES).toHaveLength(87)
  })

  it('lists every page once, with a label of its own', () => {
    const ids = DOC_PAGES.map((p) => p.id)
    expect(new Set(ids).size).toBe(ids.length)
    const labels = DOC_PAGES.map((p) => p.label)
    expect(new Set(labels).size).toBe(labels.length)
  })

  it('leaves out the weekly digest page while the digest is hidden', () => {
    expect(DOC_PAGES.some((p) => /digest/i.test(p.label))).toBe(false)
  })
})

describe('filterGroups', () => {
  it('returns every group unchanged for an empty query', () => {
    expect(filterGroups(DOC_GROUPS, '')).toBe(DOC_GROUPS)
    expect(filterGroups(DOC_GROUPS, '   ')).toBe(DOC_GROUPS)
  })

  it('matches on label', () => {
    const out = filterGroups(DOC_GROUPS, 'first report')
    const ids = out.flatMap((g) => g.pages.map((p) => p.id))
    expect(ids).toContain('quickstart')
  })

  it('drops groups with no match', () => {
    const out = filterGroups(DOC_GROUPS, 'glossary')
    expect(out.map((g) => g.label)).toEqual(['Reference'])
  })

  it('returns no groups when nothing matches', () => {
    expect(filterGroups(DOC_GROUPS, 'zzzznotathing')).toEqual([])
  })
})

describe('page size', () => {
  it.each(DOC_PAGES.map((p) => [p.id, p] as const))('"%s" is under 1,000 words', (_id, page) => {
    expect(pageWords(page)).toBeLessThan(1000)
  })
})

describe('protections page', () => {
  it('says where protections live, that you turn them on and that Verify confirms them', () => {
    const text = pageText('protections')
    expect(text).toMatch(/Protections/)
    expect(text).toMatch(/SecFlash never installs/)
    expect(text).toMatch(/Verify/)
    expect(text).toMatch(/Run audit/)
  })
})

/** The text of a Python string constant (adjacent literals joined), e.g. _VERCEL. */
function pyConst(source: string, name: string): string {
  const m = source.match(new RegExp(`^${name} = \\(\\n([\\s\\S]*?)\\n\\)`, 'm'))
  if (!m) throw new Error(`no ${name} in host_blocks.py`)
  return [...m[1].matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((s) => s[1].replace(/\\n/g, '\n')).join('')
}

describe('host firewall page', () => {
  // The worker's fix text (vitest runs from web/, next to worker/): the page gives the same steps.
  const source = readFileSync(
    join(process.cwd(), '..', 'worker', 'jobs', 'host_blocks.py'),
    'utf8',
  ).replace(/\r\n/g, '\n')
  const plain = (s: string) => plainText(s).replace(/’/g, "'")
  const page = DOC_PAGES.find((p) => p.id === HOST_BLOCK_PAGE)!

  it('lives in the Scanning group under its stable slug', () => {
    const group = DOC_GROUPS.find((g) => g.pages.some((p) => p.id === HOST_BLOCK_PAGE))
    expect(group?.label).toBe('Scanning')
  })

  it.each([
    ['vercel', '_VERCEL', 3],
    ['cloudflare', '_CLOUDFLARE', 3],
  ])('gives the same %s steps as the finding’s fix', (blockId, constant, count) => {
    const fix = pyConst(source, constant)
    const steps = page.blocks.find((b) => b.id === blockId)!.steps!.slice(0, count)
    expect(steps).toHaveLength(count)
    for (const step of steps) expect(fix).toContain(plain(step))
  })
})

describe('names match the app', () => {
  // Names the app no longer uses, or never had: the docs must not send people looking for them.
  it.each([
    ['localhost:3007', 'the MCP address is the dashboard’s own address'],
    ['Free protections', 'the guides are the tool guide pages'],
    ['Harden your server', 'folded into Protections and Fix common findings'],
    ['marked Fix', 'severity badges read Critical, Medium and Info'],
    ['Connections tab', 'the MCP page has Connect, Defaults and Approvals'],
    ['Projects list', 'removed on 18 November; Project settings is in the project dropdown'],
    ['domain verification', 'removed on 18 November'],
    ['Domain verification', 'removed on 18 November'],
    ['Weekly digest', 'hidden in the app'],
    ['Larger', 'text size is Small, Default or Large'],
  ])('never says "%s" (%s)', (stale) => {
    for (const page of DOC_PAGES) {
      const text = pageText(page.id)
      expect(text, `"${stale}" on page "${page.id}"`).not.toContain(stale)
    }
  })
})

describe('what is built', () => {
  // Words for a part that isn't built, or about what SecFlash can't do: never in the docs.
  it.each(['not wired up', 'do nothing yet', 'does nothing yet', 'coming soon', 'not built'])(
    'never says "%s"',
    (stale) => {
      for (const page of DOC_PAGES) {
        expect(pageText(page.id), `"${stale}" on page "${page.id}"`).not.toContain(stale)
      }
    },
  )
})

describe('alerts page', () => {
  // Every kind the app can list on the Alerts page is named in the docs. The test alert is
  // one you send yourself, so it needs no entry.
  const text = pageText('alerts')
  const kinds = Object.entries(KIND_LABEL).filter(([kind]) => kind !== 'test')

  it.each(kinds)('names the %s alert ("%s")', (_kind, label) => {
    expect(text).toContain(label)
  })
})

describe('Settings sections', () => {
  // The section names in the settings sidebar, read from its SETTINGS list.
  const sidebar = readFileSync(
    join(process.cwd(), 'src', 'components', 'sidebarNav.ts'),
    'utf8',
  ).replace(/\r\n/g, '\n')
  const list = sidebar.match(/^export const SETTINGS: [^\n]*= \[\n([\s\S]*?)\n\]/m)?.[1] ?? ''
  const sections = [...list.matchAll(/\['[a-z]+', '([^']+)'/g)].map((m) => m[1])
  // Not SecFlash's Settings: Docker Desktop's Resources (Install) and GitHub's Developer settings.
  const OTHER_APPS = ['Resources', 'Developer settings']

  it('reads the sections from the sidebar', () => {
    expect(sections).toContain('Account')
    expect(sections).toContain('Advanced')
  })

  it('only names Settings sections that exist', () => {
    for (const page of DOC_PAGES) {
      const text = pageStrings(page).join('\n')
      for (const [, name] of text.matchAll(/\*\*Settings\*\*, \*\*([^*]+)\*\*/g)) {
        if (OTHER_APPS.includes(name)) continue
        expect(sections, `"Settings, ${name}" on page "${page.id}"`).toContain(name)
      }
    }
  })
})

describe('content integrity', () => {
  it('has unique block ids within each page', () => {
    for (const page of DOC_PAGES) {
      const ids = page.blocks.map((b) => b.id)
      expect(new Set(ids).size, `duplicate block id in page "${page.id}"`).toBe(ids.length)
    }
  })

  it('has tables whose rows are as wide as their header', () => {
    for (const page of DOC_PAGES) {
      for (const block of page.blocks) {
        const tables = [
          ...(block.table ? [block.table] : []),
          ...(block.body ?? []).flatMap((p) => ('table' in p ? [p.table] : [])),
        ]
        for (const t of tables)
          for (const row of t.rows) expect(row.length, `${page.id}#${block.id}`).toBe(t.head.length)
      }
    }
  })

  it('only has well-formed https links', () => {
    for (const page of DOC_PAGES) {
      for (const block of page.blocks) {
        for (const link of block.links ?? []) {
          expect(link.label.length, `empty link label in "${page.id}"`).toBeGreaterThan(0)
          expect(link.url, `bad link url in "${page.id}"`).toMatch(/^https:\/\//)
        }
      }
    }
  })
})
