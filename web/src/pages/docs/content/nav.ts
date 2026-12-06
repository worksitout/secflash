// Helpers over the docs content: wiki-style section numbers for a page's headings, the sidebar
// search filter, every string a reader sees on a page (for the word checks and counts), the shots a
// page shows, the plain form of a marked-up string, and the anchor slug of a glossary term.
// Uses: the docs types. Used by: content/index (re-exported for DocsArticle, DocsToc and tests).
import type { DocBlock, DocGroup, DocPage, DocPart, DocShot } from './types'

/** Section numbers for a page's blocks, wiki-style: h2 is 1, 2, 3; h3 is 1.1, 1.2 under its h2.
    Keyed by block id, so the article headings and the TOC show the same numbers. Accordion
    (fold) blocks get no number. */
export function blockNumbers(blocks: DocBlock[]): Record<string, string> {
  const out: Record<string, string> = {}
  let major = 0
  let minor = 0
  for (const b of blocks) {
    if (b.fold) continue
    if (b.level === 3) {
      minor += 1
      out[b.id] = `${major}.${minor}`
    } else {
      major += 1
      minor = 0
      out[b.id] = `${major}`
    }
  }
  return out
}

/** Filter the nav by a free-text query against page label, summary and keywords. Groups with no
    matching page drop out. An empty query returns the groups unchanged. */
export function filterGroups(groups: DocGroup[], query: string): DocGroup[] {
  const q = query.trim().toLowerCase()
  if (!q) return groups
  return groups
    .map((g) => ({
      ...g,
      pages: g.pages.filter((p) =>
        `${p.label} ${p.summary} ${p.keywords ?? ''}`.toLowerCase().includes(q),
      ),
    }))
    .filter((g) => g.pages.length > 0)
}

function partText(part: DocPart, code: boolean): string[] {
  if ('p' in part) return [part.p]
  if ('steps' in part) return part.steps
  if ('list' in part) return part.list
  if ('code' in part) return code ? [part.code] : []
  if ('table' in part) return [...part.table.head, ...part.table.rows.flat()]
  if ('defs' in part) return part.defs.flat()
  if ('note' in part) return [part.note.title ?? '', part.note.text]
  return [part.shot.alt, part.shot.caption ?? '']
}

/** Every string a reader sees in a block: its title, text, notes, tables, code blocks (unless
    `code` is false), link labels and screenshot descriptions. */
export function blockStrings(b: DocBlock, code = true): string[] {
  return [
    b.title,
    ...(b.body ?? []).flatMap((part) => partText(part, code)),
    ...(b.paras ?? []),
    ...(b.list ?? []),
    ...(b.steps ?? []),
    ...(b.defs ?? []).flat(),
    ...(b.table ? [...b.table.head, ...b.table.rows.flat()] : []),
    code ? (b.code ?? '') : '',
    b.note?.title ?? '',
    b.note?.text ?? '',
    ...(b.links ?? []).map((l) => l.label),
    ...(b.shots ?? []).flatMap((s) => [s.alt, s.caption ?? '']),
  ].filter(Boolean)
}

/** Every string a reader sees on a page, the label and summary first. */
export function pageStrings(page: DocPage, code = true): string[] {
  return [page.label, page.summary, ...page.blocks.flatMap((b) => blockStrings(b, code))]
}

/** Every screenshot a page shows, in a block's shots or as a body part. */
export function pageShots(page: DocPage): DocShot[] {
  return page.blocks.flatMap((b) => [
    ...(b.shots ?? []),
    ...(b.body ?? []).flatMap((part) => ('shot' in part ? [part.shot] : [])),
  ])
}

/** A marked-up string as the reader reads it: **bold** loses its stars, [[term|shown]] and
    [label](/docs/...) keep only the words shown. */
export function plainText(s: string): string {
  return s
    .replace(/\*\*(.+?)\*\*/g, '$1')
    .replace(/\[\[([^\]|]+)\|([^\]]+)\]\]/g, '$2')
    .replace(/\[\[([^\]]+)\]\]/g, '$1')
    .replace(/\[([^\]]+)\]\((?:\/docs\/[^)\s]*|https:\/\/[^)\s]+)\)/g, '$1')
}

/** How many words a page has, tables and code included. */
export function pageWords(page: DocPage): number {
  return pageStrings(page)
    .map(plainText)
    .join(' ')
    .split(/\s+/)
    .filter((w) => /\w/.test(w)).length
}

/** The anchor of a glossary term: "SSRF (server-side request forgery)" is "ssrf". */
export function termId(term: string): string {
  return term
    .replace(/\s*\(.*\)$/, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
}
