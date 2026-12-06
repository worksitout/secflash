// The building blocks of a docs article, so every page reads the same: the page header (group
// eyebrow, title, summary), numbered section headings with a hairline between sections, body
// paragraphs at a ~70ch measure, numbered steps, bullet lists, key/value rows, tables, code blocks
// with a copy button, further-reading links and tinted notes (tip, info, warning, danger).
// Uses: CodeBlock (CopyButton), docs/inline (RichText), docs/GroupIcon, docs/docsSite, content
// types, lucide-react. Used by: DocsArticle, IssueCodesArticle.
import {
  ExternalLink,
  FileCode,
  FileSliders,
  Info,
  Lightbulb,
  type LucideIcon,
  OctagonAlert,
  SquareTerminal,
  TriangleAlert,
} from 'lucide-react'
import type { ReactNode } from 'react'
import { CopyButton } from '@/components/CodeBlock'
import { cn } from '@/lib/utils'
import { type DocGroup, type DocNote, type DocTable, termId } from './content'
import { useLinkable } from './docsSite'
import { GroupIcon } from './GroupIcon'
import { RichText } from './inline'

/** Body copy: a size up from the app's 14px, brighter than muted, and a ~70ch line. */
export const proseClass = 'max-w-[70ch] text-[0.9375rem] leading-[1.7] text-prose'

export function DocHeader({
  group,
  title,
  summary,
}: {
  group?: DocGroup
  title: string
  summary: string
}) {
  return (
    <header className="mb-2 border-b border-line pb-7">
      {group && (
        <div className="mb-3 flex items-center gap-2">
          <span className="flex size-6 items-center justify-center rounded-md bg-accent-surface text-accent ring-1 ring-accent-line ring-inset">
            <GroupIcon name={group.icon} className="size-3.5" />
          </span>
          <span className="text-xs font-semibold tracking-[0.08em] text-accent uppercase">
            {group.label}
          </span>
        </div>
      )}
      <h1 className="text-[2rem] leading-tight">{title}</h1>
      <p className="mt-2 max-w-[62ch] text-base leading-relaxed text-muted">{summary}</p>
    </header>
  )
}

/** A section heading. h2s open a new section: a hairline and room above (not on the first one),
    the section number in a teal tag. h3s sit inside a section with a teal number. */
export function SectionHeading({
  id,
  level,
  num,
  first,
  children,
}: {
  id: string
  level: 2 | 3
  num?: string
  first?: boolean
  children: ReactNode
}) {
  if (level === 3)
    return (
      <h3
        id={id}
        className="mt-9 mb-3 flex scroll-mt-8 items-baseline gap-2.5 text-[1.0625rem] leading-snug"
      >
        {num && (
          <span className="shrink-0 font-mono text-[0.8125rem] font-semibold text-accent tabular-nums">
            {num}
          </span>
        )}
        <span className="min-w-0">{children}</span>
      </h3>
    )
  return (
    <h2
      id={id}
      className={cn(
        'mb-4 flex scroll-mt-8 items-start gap-3 text-[1.375rem] leading-snug',
        first ? 'mt-8' : 'mt-10 border-t border-line pt-8',
      )}
    >
      {num && (
        <span className="mt-px flex h-7 min-w-7 shrink-0 items-center justify-center rounded-md bg-accent-surface px-1.5 font-mono text-[0.8125rem] font-semibold text-accent tabular-nums ring-1 ring-accent-line ring-inset">
          {num}
        </span>
      )}
      <span className="min-w-0">{children}</span>
    </h2>
  )
}

export function Para({ text, className }: { text: string; className?: string }) {
  return (
    <p className={cn('mb-4', proseClass, className)}>
      <RichText text={text} />
    </p>
  )
}

/** Numbered steps: each number in a blue round tag, so a procedure reads apart from a list. */
export function Steps({ items }: { items: string[] }) {
  return (
    <ol className="mb-5 max-w-[70ch] space-y-3">
      {items.map((s, i) => (
        <li key={i} className="flex gap-3">
          <span
            aria-hidden
            className="flex size-6 shrink-0 items-center justify-center rounded-full bg-info-surface font-mono text-xs font-semibold text-info-text ring-1 ring-info-line ring-inset"
          >
            {i + 1}
          </span>
          <span className={proseClass}>
            <RichText text={s} />
          </span>
        </li>
      ))}
    </ol>
  )
}

export function Bullets({ items }: { items: string[] }) {
  return (
    <ul className="mb-5 max-w-[70ch] space-y-2">
      {items.map((s, i) => (
        <li key={i} className="flex gap-3">
          <span aria-hidden className="mt-[0.6rem] size-1.5 shrink-0 rounded-full bg-accent" />
          <span className={proseClass}>
            <RichText text={s} />
          </span>
        </li>
      ))}
    </ul>
  )
}

/** Key/value rows as a two-column table: the term in violet on a tinted column, a line between
    rows. */
export function Defs({ items, ids }: { items: [string, string][]; ids?: boolean }) {
  return (
    <dl className="mb-5 divide-y divide-line overflow-hidden rounded-lg border border-line">
      {items.map(([term, desc]) => (
        <div
          key={term}
          id={ids ? termId(term) : undefined}
          className="grid scroll-mt-8 grid-cols-[minmax(0,12.5rem)_minmax(0,1fr)]"
        >
          <dt className="border-r border-line bg-subhead px-4 py-3 text-sm leading-[1.7] font-semibold text-term [&_code]:text-term">
            <RichText text={term} />
          </dt>
          <dd className="px-4 py-3 text-[0.9375rem] leading-[1.6] text-prose">
            <RichText text={desc} />
          </dd>
        </div>
      ))}
    </dl>
  )
}

/** A table with a header row: header cells muted on the subhead fill, a line between rows. The
    first column is the row's name, so it reads in the body colour at semibold. */
export function DocTableView({ table }: { table: DocTable }) {
  return (
    <div className="mb-5 overflow-x-auto rounded-lg border border-line">
      <table className="w-full border-collapse text-left">
        <thead className="bg-subhead">
          <tr>
            {table.head.map((h, i) => (
              <th
                key={i}
                scope="col"
                className="border-b border-line px-4 py-2.5 text-xs font-semibold tracking-[0.06em] text-muted uppercase"
              >
                <RichText text={h} />
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {table.rows.map((row, r) => (
            <tr key={r}>
              {row.map((cell, c) => (
                <td
                  key={c}
                  className={cn(
                    'px-4 py-3 align-top text-[0.9375rem] leading-[1.6]',
                    c === 0 ? 'font-semibold text-fg' : 'text-prose',
                  )}
                >
                  <RichText text={cell} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

const SHELL = /^(sudo|docker|git|cd|cp|curl|grep|pip|claude|npm|pnpm|uv|ssh|cat|mkdir)\b/

/** What a code block holds, for its label: settings (KEY=value lines), terminal commands or code. */
function codeKind(text: string): { label: string; Icon: LucideIcon } {
  const lines = text
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && !l.startsWith('//'))
  if (lines.length && lines.every((l) => /^[A-Z][A-Z0-9_]*=/.test(l)))
    return { label: 'Settings', Icon: FileSliders }
  if (lines.length && SHELL.test(lines[0])) return { label: 'Terminal', Icon: SquareTerminal }
  return { label: 'Code', Icon: FileCode }
}

/** A code block on the well colour, with a header strip (what it is, Copy). Comment lines are
    muted so the commands stand out. */
export function DocCode({ text }: { text: string }) {
  const { label, Icon } = codeKind(text)
  return (
    <div className="mb-5 overflow-hidden rounded-lg border border-line bg-well">
      <div className="flex items-center gap-2 border-b border-line bg-subhead py-1.5 pr-1.5 pl-3.5">
        <Icon className="size-4 text-accent" aria-hidden />
        <span className="text-xs font-semibold tracking-[0.06em] text-muted uppercase">
          {label}
        </span>
        <span className="ml-auto">
          <CopyButton text={text} ariaLabel={`Copy ${label.toLowerCase()}`} />
        </span>
      </div>
      <pre className="overflow-x-auto px-4 py-3.5 font-mono text-[0.8125rem] leading-6 break-words whitespace-pre-wrap">
        {text.split('\n').map((line, i) => {
          const t = line.trim()
          const comment = t.startsWith('#') || t.startsWith('//')
          return (
            <span key={i} className={cn('block', comment ? 'text-muted' : 'text-fg')}>
              {line || ' '}
            </span>
          )
        })}
      </pre>
    </div>
  )
}

function host(url: string): string {
  try {
    return new URL(url).hostname.replace(/^www\./, '')
  } catch {
    return ''
  }
}

/** External links under a block: a small "Read more" label, then each link in blue with its
    site's name. */
export function LinkList({ links }: { links: { label: string; url: string }[] }) {
  const canLink = useLinkable()
  return (
    <div className="mb-5">
      <div className="mb-2 text-xs font-semibold tracking-[0.06em] text-muted uppercase">
        Read more
      </div>
      <ul className="space-y-1.5">
        {links.map((l) => (
          <li key={l.url} className="flex items-baseline gap-2">
            <ExternalLink
              className="size-3.5 shrink-0 translate-y-0.5 text-info-text"
              aria-hidden
            />
            {canLink(l.url) ? (
              <a
                href={l.url}
                target="_blank"
                rel="noopener noreferrer"
                className="text-[0.9375rem] text-info-text underline decoration-info-line underline-offset-4 hover:decoration-current"
              >
                {l.label}
              </a>
            ) : (
              <span className="text-[0.9375rem] text-prose">{l.label}</span>
            )}
            <span className="font-mono text-xs text-muted">{host(l.url)}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

const NOTE: Record<DocNote['tone'], { box: string; ink: string; Icon: LucideIcon; title: string }> =
  {
    tip: {
      box: 'border-accent-line bg-accent-surface',
      ink: 'text-accent',
      Icon: Lightbulb,
      title: 'Tip',
    },
    info: {
      box: 'border-info-line bg-info-surface',
      ink: 'text-info-text',
      Icon: Info,
      title: 'Good to know',
    },
    warning: {
      box: 'border-medium-line bg-medium-surface',
      ink: 'text-medium-text',
      Icon: TriangleAlert,
      title: 'Warning',
    },
    danger: {
      box: 'border-critical-line bg-critical-surface',
      ink: 'text-critical-text',
      Icon: OctagonAlert,
      title: 'Danger',
    },
  }

/** A tinted aside: the tone's fill and a full hairline (never a coloured left border), its icon
    and title in the tone's colour, the words in body colour. */
export function Note({ note }: { note: DocNote }) {
  const t = NOTE[note.tone]
  return (
    <div
      role="note"
      className={cn('mb-5 flex max-w-[70ch] gap-3 rounded-lg border px-4 py-3.5', t.box)}
    >
      <t.Icon className={cn('mt-[0.1875rem] size-[1.125rem] shrink-0', t.ink)} aria-hidden />
      <div className="min-w-0">
        <div className={cn('text-sm leading-6 font-semibold', t.ink)}>{note.title ?? t.title}</div>
        <p className="mt-0.5 text-[0.9375rem] leading-[1.7] text-prose">
          <RichText text={note.text} />
        </p>
      </div>
    </div>
  )
}
