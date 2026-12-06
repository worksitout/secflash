// The Agent prompts page's small Markdown reader: turns a prompt's text into elements (headings,
// paragraphs kept line by line, lists, tables, indented samples and fenced code on a dark block)
// and lists its headings for the dialog's section nav. Builds React elements only, never HTML from
// the text.
// Uses: react. Used by: PromptDialog.
import type { ReactNode } from 'react'

const FENCE = /^\s*```\s*([\w-]*)\s*$/
const HEADING = /^(#{1,4})\s+(.*)$/
const ITEM = /^(\s*)(\d+\.|[-*])\s+(.*)$/
const TABLE_SEP = /^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$/
const INDENTED = /^ {2,}\S/
const INLINE = /(`[^`\n]+`|\*\*[^*\n]+\*\*)/

export interface Head {
  id: string
  text: string
  level: number
}

const indentOf = (line: string) => (line.match(/^ */) ?? [''])[0].length
const blank = (line: string) => !line.trim()

/** Inline marks: `code` and **bold**; everything else stays text. */
function inline(text: string): ReactNode[] {
  return text
    .split(INLINE)
    .filter(Boolean)
    .map((part, i) => {
      if (part.length > 2 && part.startsWith('`') && part.endsWith('`'))
        return (
          <code key={i} className="rounded-sm bg-raised px-1 py-px font-mono text-meta text-fg">
            {part.slice(1, -1)}
          </code>
        )
      if (part.length > 4 && part.startsWith('**') && part.endsWith('**'))
        return (
          <strong key={i} className="font-semibold text-fg">
            {part.slice(2, -2)}
          </strong>
        )
      return part
    })
}

function dedent(list: string[]): string[] {
  const min = Math.min(...list.filter((l) => !blank(l)).map(indentOf))
  return list.map((l) => l.slice(Math.min(min, indentOf(l))))
}

const cells = (row: string) =>
  row
    .trim()
    .replace(/^\|/, '')
    .replace(/\|$/, '')
    .split('|')
    .map((c) => c.trim())

function startsBlock(line: string, next: string | undefined): boolean {
  return (
    FENCE.test(line) ||
    HEADING.test(line) ||
    ITEM.test(line) ||
    INDENTED.test(line) ||
    (/^\s*\|/.test(line) && next !== undefined && TABLE_SEP.test(next))
  )
}

const HEADING_CLASS: Record<number, string> = {
  1: 'mb-3.5 font-heading text-heading font-extrabold text-fg',
  2: 'mt-8 mb-3 border-b border-line pb-1.5 font-heading text-title font-extrabold text-fg',
  3: 'mt-6 mb-2 font-heading text-body font-extrabold text-fg',
  4: 'mt-5 mb-2 text-body font-semibold text-fg',
}

/** One list from src[i]; returns the element and the index after it. */
function list(src: string[], start: number, key: string): [ReactNode, number] {
  let i = start
  const first = src[i].match(ITEM)!
  const base = first[1].length
  const ordered = /\d/.test(first[2])
  const items: { n: number; text: string; sub: string[] }[] = []
  while (i < src.length) {
    const line = src[i]
    if (blank(line)) {
      let j = i + 1
      while (j < src.length && blank(src[j])) j++
      const m = j < src.length ? src[j].match(ITEM) : null
      if (m && m[1].length === base && /\d/.test(m[2]) === ordered) {
        i = j
        continue
      }
      if (j < src.length && indentOf(src[j]) > base && items.length) {
        items[items.length - 1].sub.push('')
        i = j
        continue
      }
      break
    }
    const m = line.match(ITEM)
    if (m && m[1].length === base) {
      if (/\d/.test(m[2]) !== ordered) break
      items.push({ n: ordered ? parseInt(m[2], 10) : 0, text: m[3], sub: [] })
      i++
      continue
    }
    if (indentOf(line) > base && items.length) {
      items[items.length - 1].sub.push(line)
      i++
      continue
    }
    break
  }
  const kids = items.map((it, k) => (
    <li key={k} className="my-1 marker:text-muted">
      {inline(it.text)}
      {it.sub.length ? render(dedent(it.sub), '', `${key}-${k}`).nodes : null}
    </li>
  ))
  const cls = 'mb-3.5 pl-6'
  const el = ordered ? (
    <ol
      key={key}
      className={`list-decimal ${cls}`}
      start={items[0]?.n !== 1 ? items[0]?.n : undefined}
    >
      {kids}
    </ol>
  ) : (
    <ul key={key} className={`list-disc ${cls}`}>
      {kids}
    </ul>
  )
  return [el, i]
}

/** Text to elements and its headings. idPrefix keeps heading ids unique on the page ('' gives
 * none, for nested blocks). */
export function render(
  text: string | string[],
  idPrefix: string,
  keyPrefix = 'b',
): { nodes: ReactNode[]; heads: Head[] } {
  const src = Array.isArray(text) ? text : text.replace(/\r/g, '').split('\n')
  const nodes: ReactNode[] = []
  const heads: Head[] = []
  let i = 0
  const key = () => `${keyPrefix}-${nodes.length}`
  while (i < src.length) {
    const line = src[i]
    if (blank(line)) {
      i++
      continue
    }
    const fence = line.match(FENCE)
    if (fence) {
      const body: string[] = []
      i++
      while (i < src.length && !FENCE.test(src[i])) body.push(src[i++])
      i++
      nodes.push(
        <div
          key={key()}
          className="relative mt-1 mb-4 max-w-[60rem] rounded-sm border border-line bg-brand-ink"
        >
          {fence[1] ? (
            <span className="absolute top-1.5 right-2.5 font-mono text-meta text-paper/55">
              {fence[1]}
            </span>
          ) : null}
          <pre className="m-0 px-4.5 py-4 font-mono text-meta leading-relaxed break-words whitespace-pre-wrap text-paper/85">
            <code>{body.join('\n')}</code>
          </pre>
        </div>,
      )
      continue
    }
    const hd = line.match(HEADING)
    if (hd) {
      const level = hd[1].length
      const id = idPrefix ? `${idPrefix}-${heads.length}` : undefined
      const Tag = `h${Math.min(level + 1, 5)}` as 'h2'
      if (id) heads.push({ id, text: hd[2].replace(/[`*]/g, ''), level })
      nodes.push(
        <Tag key={key()} id={id} className={HEADING_CLASS[level]}>
          {inline(hd[2])}
        </Tag>,
      )
      i++
      continue
    }
    if (/^\s*\|/.test(line) && i + 1 < src.length && TABLE_SEP.test(src[i + 1])) {
      const head = cells(line)
      i += 2
      const rows: string[][] = []
      while (i < src.length && /^\s*\|/.test(src[i])) rows.push(cells(src[i++]))
      nodes.push(
        <div
          key={key()}
          className="mt-1 mb-4 max-w-[60rem] overflow-x-auto rounded-sm border border-line"
        >
          <table className="w-full border-collapse text-table">
            <thead>
              <tr>
                {head.map((c, k) => (
                  <th
                    key={k}
                    className="bg-subhead px-2.5 py-1.5 text-left align-top font-semibold text-fg"
                  >
                    {inline(c)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, n) => (
                <tr key={n}>
                  {head.map((_, k) => (
                    <td key={k} className="border-t border-line px-2.5 py-1.5 text-left align-top">
                      {inline(r[k] ?? '')}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      )
      continue
    }
    if (ITEM.test(line)) {
      const [el, next] = list(src, i, key())
      nodes.push(el)
      i = next
      continue
    }
    if (INDENTED.test(line)) {
      const body: string[] = []
      while (
        i < src.length &&
        (INDENTED.test(src[i]) ||
          (blank(src[i]) && i + 1 < src.length && INDENTED.test(src[i + 1])))
      )
        body.push(src[i++])
      nodes.push(
        <pre
          key={key()}
          className="mb-3.5 max-w-[60rem] rounded-sm border border-line bg-well px-3.5 py-2.5 font-mono text-meta leading-relaxed break-words whitespace-pre-wrap text-fg"
        >
          {dedent(body).join('\n')}
        </pre>,
      )
      continue
    }
    const para = [line]
    i++
    while (i < src.length && !blank(src[i]) && !startsBlock(src[i], src[i + 1])) para.push(src[i++])
    nodes.push(
      <p key={key()} className="mb-3">
        {para.map((l, k) => (
          <span key={k}>
            {k > 0 && <br />}
            {inline(l.trim())}
          </span>
        ))}
      </p>,
    )
  }
  return { nodes, heads }
}
