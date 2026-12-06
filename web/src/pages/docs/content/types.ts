// The shape of the docs content: groups of pages, each page a list of heading blocks (prose,
// lists, steps, definitions, tables, code, external links, a tinted note, screenshots, or the same
// parts in any order as a body). The page body and the "On this page" TOC both render from the same
// blocks, so they never drift. Text may hold **bold**, [[glossary term]] and [label](/docs/page#id).
// Uses: nothing. Used by: every file in this folder (the index re-exports them).

/** A screenshot of the screen the block is about: an entry of pages/docs/shots.json by id. */
export interface DocShot {
  id: string
  /** What the screen shows, in plain words (never "screenshot of"). */
  alt: string
  /** Only when it adds a fact the text above doesn't give. */
  caption?: string
}

/** A short boxed aside: tip (teal), info (blue), warning (orange) or danger (red). */
export interface DocNote {
  tone: 'tip' | 'info' | 'warning' | 'danger'
  title?: string
  text: string
  /** 'start' shows it before the block's paragraphs; the default is after them. */
  at?: 'start' | 'end'
}

/** A table with a header row; every row has as many cells as the header. */
export interface DocTable {
  head: string[]
  rows: string[][]
}

/** One part of a block's body, for blocks whose paragraphs, steps, code and tables interleave. */
export type DocPart =
  | { p: string }
  | { steps: string[] }
  | { list: string[] }
  | { code: string }
  | { table: DocTable }
  | { defs: [string, string][] }
  | { note: DocNote }
  | { shot: DocShot }

export interface DocBlock {
  /** Anchor id; must be unique within its page. */
  id: string
  title: string
  level: 2 | 3
  /** A look-up section shown closed, as an accordion; left out of the TOC and the numbering. */
  fold?: boolean
  /** Parts shown in this order, before the fixed fields below. */
  body?: DocPart[]
  paras?: string[]
  list?: string[]
  steps?: string[]
  defs?: [string, string][]
  /** Gives each defs row an anchor (its term as a slug), for the glossary. */
  defIds?: boolean
  table?: DocTable
  code?: string
  /** External links shown under the block (official sites / setup docs). */
  links?: { label: string; url: string }[]
  note?: DocNote
  /** Screenshots shown at the end of the block, before its links. */
  shots?: DocShot[]
}

export interface DocPage {
  id: string
  label: string
  /** One-line summary shown under the page title. */
  summary: string
  /** Extra words the search box matches on, beyond the label. */
  keywords?: string
  blocks: DocBlock[]
}

export interface DocGroup {
  label: string
  /** What a reader comes here to do, shown on the docs front page. */
  summary: string
  /** Lucide icon name, shown beside the group in the sidebar and above its pages' titles. */
  icon: string
  pages: DocPage[]
}
