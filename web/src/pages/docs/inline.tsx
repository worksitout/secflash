// Inline formatting for docs prose: `backticks`, **bold** (a button or screen name), [[glossary
// terms]] (a link to the term's Glossary entry with its one-line meaning on hover), [links](/docs/
// page#id) to other docs pages, and the code-like words it finds by itself (web addresses, file
// paths and names, ENV_VARS, snake_case names) as inline code; issue codes (SF-SEC-307) link to
// their Issue codes entry. The rest stays text.
// Uses: react-router, lib/issueCodes (codeHref), content/glossary, docs/docsSite (app links in
// the public docs). Used by: docs/prose, inline.test.
import { Fragment, type ReactNode } from 'react'
import { Link } from 'react-router'
import { codeHref } from '@/lib/issueCodes'
import { glossaryEntry, glossaryHref } from './content/glossary'
import { useLinkable } from './docsSite'

const EXT = '(?:sh|md|ya?ml|json|toml|conf|log|txt|env|example)'

/** One alternation per kind; the order decides which wins when two could match. */
const PATTERN = new RegExp(
  [
    // `code`, written out
    String.raw`\x60(?<tick>[^\x60]+)\x60`,
    // [label](/docs/<page>#<id>) or [label](https://...)
    String.raw`\[(?<label>[^\]]+)\]\((?<href>\/docs\/[^)\s]*|https:\/\/[^)\s]+)\)`,
    // [[term]] or [[term|shown words]]
    String.raw`\[\[(?<term>[^\]|]+)(?:\|(?<shown>[^\]]+))?\]\]`,
    // **bold**
    String.raw`\*\*(?<bold>.+?)\*\*`,
    // issue codes: SF-SEC-307
    String.raw`(?<issue>\bSF-[A-Z]{3}-\d{3}\b)`,
    // web addresses, with <placeholders> that may hold spaces: https://<your SecFlash>/api/mcp
    String.raw`https?:\/\/(?:<[^>]*>|[^\s<,)])+`,
    // absolute or home-relative paths, with an optional query: /etc/ssh, ~/.ssh, /mcp?tab=approvals
    String.raw`(?<![\w/.-])(?:~|\.{1,2})?\/[\w.*-]+(?:\/[\w.*-]*)*(?:\?[\w=&.-]+)?`,
    // relative paths with two or more slashes, or ending in a known file type
    String.raw`(?<![\w/.-])[a-z][\w.-]*(?:\/[\w.*-]+){2,}\/?`,
    String.raw`(?<![\w/.-])[a-z][\w.-]*\/[\w.-]+\.${EXT}\b`,
    // file names: install.sh, docker-compose.yml, .env, .secflashignore
    String.raw`(?<![\w/.-])(?:\.env|\.[a-z]+ignore|[\w-]+\.${EXT})\b`,
    // ENV_VARS, with an optional =value
    String.raw`\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b(?:=[^\s,)]*)?`,
    // snake_case names: get_inventory, sshd_config, authorized_keys
    String.raw`\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b`,
  ].join('|'),
  'g',
)

export interface InlinePart {
  kind: 'text' | 'code' | 'issue' | 'bold' | 'term' | 'link'
  /** The words shown. */
  text: string
  /** term: the glossary term; link: the address. */
  target?: string
}

/** Split a content string into text, inline-code, issue-code, bold, glossary-term and link parts.
    A found (unmarked) match's trailing sentence punctuation stays in the text. */
export function inlineParts(text: string): InlinePart[] {
  const out: InlinePart[] = []
  let last = 0
  for (const m of text.matchAll(PATTERN)) {
    const g = m.groups ?? {}
    const start = m.index
    let part: InlinePart
    let end = start + m[0].length
    if (g.tick !== undefined) part = { kind: 'code', text: g.tick }
    else if (g.label !== undefined) part = { kind: 'link', text: g.label, target: g.href }
    else if (g.term !== undefined) part = { kind: 'term', text: g.shown ?? g.term, target: g.term }
    else if (g.bold !== undefined) part = { kind: 'bold', text: g.bold }
    else {
      let word = m[0]
      const trail = word.match(/[.,:;]+$/)?.[0] ?? ''
      word = word.slice(0, word.length - trail.length)
      if (!word || word === '/') continue
      part = { kind: g.issue ? 'issue' : 'code', text: word }
      end = start + word.length
    }
    if (start > last) out.push({ kind: 'text', text: text.slice(last, start) })
    out.push(part)
    last = end
  }
  if (last < text.length) out.push({ kind: 'text', text: text.slice(last) })
  return out
}

/** Inline code chip: mono, a raised fill and a hairline, so it reads apart from the words. */
export const inlineCodeClass =
  'rounded-sm border border-line bg-raised px-1 py-px font-mono text-[0.84em] text-fg'

const linkClass =
  'text-info-text underline decoration-info-line underline-offset-4 hover:decoration-current'

function InlinePiece({ p }: { p: InlinePart }): ReactNode {
  const canLink = useLinkable()
  switch (p.kind) {
    case 'text':
      return p.text
    case 'bold':
      return <strong className="font-semibold text-fg">{p.text}</strong>
    case 'issue':
      return (
        <Link
          to={codeHref(p.text)}
          className={`${inlineCodeClass} text-info-text no-underline hover:border-info-line`}
        >
          {p.text}
        </Link>
      )
    case 'term': {
      const entry = glossaryEntry(p.target ?? p.text)
      return (
        <Link
          to={glossaryHref(p.target ?? p.text)}
          title={entry ? `${entry[0]}: ${entry[1]}` : undefined}
          className="text-inherit underline decoration-muted decoration-dotted underline-offset-4 hover:text-fg hover:decoration-current"
        >
          {p.text}
        </Link>
      )
    }
    case 'link':
      // The public docs show a link into the dashboard as its words (docsSite).
      if (p.target && !canLink(p.target)) return p.text
      return p.target?.startsWith('/') ? (
        <Link to={p.target} className={linkClass}>
          {p.text}
        </Link>
      ) : (
        <a href={p.target} target="_blank" rel="noopener noreferrer" className={linkClass}>
          {p.text}
        </a>
      )
    default:
      return <code className={inlineCodeClass}>{p.text}</code>
  }
}

export function RichText({ text }: { text: string }): ReactNode {
  return inlineParts(text).map((p, i) => (
    <Fragment key={i}>
      <InlinePiece p={p} />
    </Fragment>
  ))
}
