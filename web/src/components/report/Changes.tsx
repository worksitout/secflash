// What changed since the previous scan: a heading like the other report sections, then New, Came
// back and Fixed as columns split by thin rules on one card. Every line is a link:
// an open finding jumps to its row in its group tab (opens it, scrolls to it, highlights it
// briefly); a fixed one opens its issue page. The code chip beside it explains the code. A list
// longer than 10 gets its own scroll bar.
// Uses: lucide-react, react-router, report/Codes, report/util, src/api/report.
// Used by: report/ReportBottom, report/ParentCompare, report/CompareParts (ChangeColumn).
import { CircleCheck, CirclePlus, RotateCcw, type LucideIcon } from 'lucide-react'
import { useMemo } from 'react'
import { Link } from 'react-router'
import type { ChangeItem, ReportData } from '@/api/report'
import { cn } from '@/lib/utils'
import { CodeChip } from './Codes'
import { allRows, shortDate } from './util'

const LINE =
  'block w-full min-w-0 cursor-pointer rounded-sm py-[3px] text-left hover:underline focus-visible:underline'
/** Lists longer than this scroll inside a capped height. */
export const SCROLL_AFTER = 10

export function ChangeColumn({
  title,
  items,
  Icon,
  tone,
  empty,
  rows,
  onJump,
}: {
  title: string
  items: ChangeItem[]
  Icon: LucideIcon
  tone: string
  empty: string
  rows: Set<string>
  onJump?: (key: string) => void
}) {
  const scroll = items.length > SCROLL_AFTER
  return (
    <div className="min-w-0 px-5 first:pl-0 last:pr-0">
      <h3 className="mb-2 flex items-center gap-2 font-sans text-[0.8125rem] font-semibold">
        <Icon className={cn('size-4', tone)} aria-hidden />
        {title}
        <span className="font-mono text-xs font-medium text-muted">{items.length}</span>
      </h3>
      {items.length === 0 ? (
        <p className="text-[0.8125rem] text-muted">{empty}</p>
      ) : (
        <ul
          data-change-list={title}
          tabIndex={scroll ? 0 : undefined}
          aria-label={scroll ? `${title} (scrolls)` : undefined}
          className={cn(
            '-mx-1.5 grid gap-0.5 text-[0.8125rem]',
            scroll && 'max-h-72 overflow-y-auto pr-1',
          )}
        >
          {items.map((c) => {
            const jumpable = onJump && c.key && rows.has(c.key)
            return (
              <li
                key={c.finding_id}
                className="grid grid-cols-[96px_minmax(0,1fr)] items-baseline gap-2.5 px-1.5"
              >
                <span>{c.code && <CodeChip code={c.code} />}</span>
                {jumpable ? (
                  <button type="button" className={LINE} onClick={() => onJump(c.key!)}>
                    {c.title}
                  </button>
                ) : (
                  <Link to={`/issues/${c.finding_id}`} className={cn(LINE, 'no-underline')}>
                    {c.title}
                  </Link>
                )}
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}

export function Changes({ r, onJump }: { r: ReportData; onJump?: (key: string) => void }) {
  const ch = r.changes
  const rows = useMemo(() => new Set(allRows(r).map((x) => x.row.key)), [r])
  if (!ch) return null
  const cols = [
    { title: 'New', items: ch.new, Icon: CirclePlus, tone: 'text-medium', empty: 'Nothing new.' },
    ...(ch.came_back
      ? [
          {
            title: 'Came back',
            items: ch.came_back,
            Icon: RotateCcw,
            tone: 'text-critical-text',
            empty: 'Nothing came back.',
          },
        ]
      : []),
    {
      title: 'Fixed',
      items: ch.fixed,
      Icon: CircleCheck,
      tone: 'text-ok',
      empty: 'Nothing fixed since then.',
    },
  ]
  return (
    <section aria-labelledby="chg" data-changes>
      <div className="mb-2.5 flex items-baseline gap-2.5">
        <h2 id="chg" className="text-base">
          What changed since report #{ch.since_scan_id}
        </h2>
        <span className="text-[0.8125rem] text-muted">{shortDate(ch.since)}</span>
      </div>
      <div
        className={cn(
          'surface grid divide-x divide-line rounded-lg border border-line px-[18px] py-4',
          cols.length === 3 ? 'grid-cols-3' : 'grid-cols-2',
        )}
      >
        {cols.map((c) => (
          <ChangeColumn key={c.title} {...c} rows={rows} onJump={onJump} />
        ))}
      </div>
    </section>
  )
}
