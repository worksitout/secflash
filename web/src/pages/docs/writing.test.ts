// The docs writing rules as a test: every string a reader sees in the docs (each page, the front
// page's category lines, the glossary) is checked against docs/writing/banned.txt, the same list
// docs/writing/check.py reads, with the same matching (whole words and phrases, any case, a code
// span or code block left out, "PageSpeed Insights" allowed as a product name), and for em dashes,
// en dashes, arrows, check marks and the ellipsis character.
// Uses: content, content/glossary, docs/writing/banned.txt (read as text), vitest. Used by: vitest.
/// <reference types="node" />
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { DOC_GROUPS, DOC_PAGES, pageStrings } from './content'
import { GLOSSARY } from './content/glossary'

const BANNED = readFileSync(join(process.cwd(), '..', 'docs', 'writing', 'banned.txt'), 'utf8')
  .split(/\r?\n/)
  .map((l) => l.trim())
  .filter((l) => l && !l.startsWith('#'))

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const PATTERNS = BANNED.map(
  (b) => [b, new RegExp(`(?<![\\w-])${escape(b)}(?![\\w-])`, 'i')] as const,
)
const SYMBOLS: [string, string][] = [
  ['em dash', '—'],
  ['en dash', '–'],
  ['arrow', '→'],
  ['check mark', '✓'],
  ['ellipsis character', '…'],
]
/** Product names that hold a banned word, and code spans, are taken out before the check. */
const clean = (s: string) => s.replace(/PageSpeed Insights/g, '').replace(/`[^`\n]*`/g, '')

/** Every hit in one string, as "what was found". */
function hits(text: string): string[] {
  const t = clean(text)
  return [
    ...PATTERNS.filter(([, re]) => re.test(t)).map(([b]) => `banned: ${b}`),
    ...SYMBOLS.filter(([, c]) => t.includes(c)).map(([name]) => name),
  ]
}

describe('the word list', () => {
  it('is read from docs/writing/banned.txt', () => {
    expect(BANNED.length).toBeGreaterThan(200)
    expect(BANNED).toContain('delve')
  })

  it('matches whole words and phrases in any case, not parts of words', () => {
    expect(hits('We delve into it.')).toEqual(['banned: delve', 'banned: delve into'])
    expect(hits('In Order To start')).toEqual(['banned: in order to'])
    expect(hits('A robustness test')).toEqual([])
    expect(hits('Google PageSpeed Insights runs it')).toEqual([])
    expect(hits('Open Settings → Advanced')).toEqual(['arrow'])
    expect(hits('Run `leverage --help` once')).toEqual([])
  })
})

describe('docs text', () => {
  const sources: [string, string[]][] = [
    ...DOC_PAGES.map((p): [string, string[]] => [`page "${p.id}"`, pageStrings(p, false)]),
    ['the front page', DOC_GROUPS.flatMap((g) => [g.label, g.summary])],
    ['the glossary', GLOSSARY.flat()],
  ]

  it.each(sources)('%s has no banned word, phrase or symbol', (_where, strings) => {
    const found = strings.flatMap((s) => hits(s).map((h) => `${h} in "${s.slice(0, 80)}"`))
    expect(found).toEqual([])
  })
})
