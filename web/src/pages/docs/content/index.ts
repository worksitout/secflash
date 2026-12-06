// Docs content as plain data, one folder per sidebar category; this index puts the categories in
// nav order (with what a reader comes to each for, shown on the front page), re-exports the types
// and helpers, and says whether a docs address resolves (a page, a heading on it, a glossary word,
// an issue code), so importers keep using '@/pages/docs/content'.
// Uses: every folder in this one, lib/issueCodes. Used by: DocsPage, DocsHome, DocsArticle,
// DocsSidebar, DocsToc, DocsSearch, lib/commandItems, tests.
import { ISSUE_CODES } from '@/lib/issueCodes'
import { CONNECTING_PAGES } from './connecting'
import { GLOSSARY_PAGES } from './glossary'
import { termId } from './nav'
import { PROTECTION_PAGES } from './protections'
import { RESULTS_PAGES } from './reading-results'
import { REFERENCE_PAGES } from './reference'
import { RUNNING_PAGES } from './running'
import { SCANNING_PAGES } from './scanning'
import { SERVER_PAGES } from './servers'
import { START_PAGES } from './start-here'
import type { DocGroup, DocPage } from './types'
import { WATCHING_PAGES } from './watching'

export type { DocBlock, DocGroup, DocNote, DocPage, DocPart, DocShot, DocTable } from './types'
export {
  blockNumbers,
  blockStrings,
  filterGroups,
  pageShots,
  pageStrings,
  pageWords,
  plainText,
  termId,
} from './nav'

/** The glossary goes after Limits and numbers, before the questions and the parts list. */
function withGlossary(pages: DocPage[]): DocPage[] {
  const at = pages.findIndex((p) => p.id === 'limits') + 1 || pages.length
  return [...pages.slice(0, at), ...GLOSSARY_PAGES, ...pages.slice(at)]
}

export const DOC_GROUPS: DocGroup[] = [
  {
    label: 'Start here',
    summary: 'Install SecFlash and get a first report.',
    icon: 'rocket',
    pages: START_PAGES,
  },
  {
    label: 'Scanning',
    summary: 'Run a scan, connect a repo and set what a scan may touch.',
    icon: 'radar',
    pages: SCANNING_PAGES,
  },
  {
    label: 'Reading results',
    summary: 'Understand an issue, a score or a report, and what to do next.',
    icon: 'list-checks',
    pages: RESULTS_PAGES,
  },
  {
    label: 'Watching and alerts',
    summary: 'Get told when something breaks or changes.',
    icon: 'bell',
    pages: WATCHING_PAGES,
  },
  {
    label: 'Servers',
    summary: 'Check and harden a server, and see what changes on it.',
    icon: 'server',
    pages: SERVER_PAGES,
  },
  {
    label: 'Protections',
    summary: 'Add a firewall, a tunnel or backups around your apps.',
    icon: 'shield-check',
    pages: PROTECTION_PAGES,
  },
  {
    label: 'Connecting and automation',
    summary: 'Connect a coding agent, CI or an issue tracker.',
    icon: 'bot',
    pages: CONNECTING_PAGES,
  },
  {
    label: 'Running SecFlash',
    summary: 'Add people, update, back up or move SecFlash.',
    icon: 'wrench',
    pages: RUNNING_PAGES,
  },
  {
    label: 'Reference',
    summary: 'Look up an issue code, a setting, a number or a word.',
    icon: 'help-circle',
    pages: withGlossary(REFERENCE_PAGES),
  },
]

/** Flat list of pages in nav order, for prev/next. */
export const DOC_PAGES: DocPage[] = DOC_GROUPS.flatMap((g) => g.pages)

const CODES = new Set(ISSUE_CODES.map((c) => c.code))

/** Whether a docs page exists, or with an anchor whether the page has it: a heading, a glossary
    word, or on Issue codes a code, a code range or a group. */
export function docHas(pageId: string, anchor?: string): boolean {
  const page = DOC_PAGES.find((p) => p.id === pageId)
  if (!page) return false
  if (!anchor) return true
  if (page.blocks.some((b) => b.id === anchor)) return true
  if (page.blocks.some((b) => b.defIds && b.defs?.some(([t]) => termId(t) === anchor))) return true
  return page.id === 'issue-codes' && CODES.has(anchor)
}
