// StatStrip: a row of small numbers in one bar (label, number, optional unit), the compact take on
// ScoreTile for a page that wants the figures without the big tiles. A score or days-left cell has
// a thin meter under its number in the score's colour, and a caption line under that ("6 of 9
// checks", "days left") that never wraps: "checks" shows only where the cell has room. A cell
// with `to` links to its detail page, with a one-line hint on hover and keyboard focus; without
// it, it's a plain figure. AreaStatCell shows a 0-100 score (its Good / Needs work / Poor word
// stays for screen readers and in the hint) with what it rests on, or the reason it has none in
// the hint.
// Uses: ScoreTile (score colours, ScoreMeter), ui/tooltip, react-router.
// Used by: App Overview, Uptime and Speed pages, the Monitoring area.
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import type { ScoreBasisInfo, Severity } from '@/api/types'
import { ScoreMeter, scoreSeverity, scoreWord } from '@/components/ScoreTile'
import { Tooltip } from '@/components/ui/tooltip'
import { cn } from '@/lib/utils'

export function StatStrip({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div
      className={cn('surface flex divide-x divide-line rounded-lg border border-line', className)}
    >
      {children}
    </div>
  )
}

export function StatCell({
  label,
  value,
  unit,
  note,
  severity,
  meter,
  srText,
  to,
  tip,
}: {
  label: string
  /** null shows a dash: nothing measured yet. */
  value: ReactNode
  /** Small text right after the number ("%", "new"), kept on one line. */
  unit?: string
  /** A caption on its own line under the number and meter ("6 of 9 checks", "days left"),
   * cut short rather than wrapped. */
  note?: ReactNode
  /** The meter's colour; null is no data. */
  severity: Severity | null
  /** How full the meter under the number is (0 to 1), null for an empty track (no data yet);
   * leave it out for figures that aren't a score or days left (counts). */
  meter?: number | null
  /** Extra words for screen readers, after the number. */
  srText?: string
  /** The detail page; without it the cell is a plain figure. */
  to?: string
  tip?: string
}) {
  const body = (
    <>
      <span className="block truncate text-xs text-muted">{label}</span>
      <span className="mt-0.5 flex min-w-0 items-baseline gap-1">
        {value === null ? (
          <span className="font-heading text-xl leading-7 font-extrabold text-muted">
            <span aria-hidden>–</span>
            <span className="sr-only">No data yet</span>
          </span>
        ) : (
          <span className="shrink-0 font-heading text-xl leading-7 font-extrabold tabular-nums">
            {value}
          </span>
        )}
        {unit && value !== null && (
          <span className="min-w-0 truncate text-xs text-muted">{unit}</span>
        )}
        {srText && <span className="sr-only">{srText}</span>}
      </span>
      {meter !== undefined && (
        <ScoreMeter
          fraction={value === null ? null : meter}
          severity={severity}
          className="mt-1.5"
        />
      )}
      {note && value !== null && (
        <span className="mt-1.5 block truncate text-xs text-muted">{note}</span>
      )}
    </>
  )
  if (!to) return <div className="@container block min-w-0 flex-1 px-4 py-2.5 text-fg">{body}</div>
  const link = (
    <Link
      to={to}
      className="@container block min-w-0 flex-1 px-4 py-2.5 text-fg no-underline first:rounded-l-lg last:rounded-r-lg hover:bg-hover focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus"
    >
      {body}
    </Link>
  )
  if (!tip) return link
  return (
    <Tooltip content={tip} side="bottom" className="max-w-none whitespace-nowrap">
      {link}
    </Tooltip>
  )
}

export function AreaStatCell({
  label,
  score,
  rests,
  to,
  tip,
}: {
  label: string
  score: number | null | undefined
  /** What the score rests on: "6 of 9 checks" under the meter, or why there is none. */
  rests?: ScoreBasisInfo
  to?: string
  tip?: string
}) {
  const has = score !== null && score !== undefined
  // "11 of 11 checks", with the word only where the cell has room for it (a 1280px screen fits
  // "11 of 11"), so the line never wraps or ends in an ellipsis.
  const counted = rests?.of ? (
    <>
      {rests.ran ?? 0} of {rests.of}
      <span className="hidden @[6rem]:inline"> {rests.of === 1 ? 'check' : 'checks'}</span>
    </>
  ) : undefined
  const why = !has && rests?.no_score ? rests.no_score : undefined
  return (
    <StatCell
      label={label}
      value={has ? score : null}
      note={counted}
      severity={has ? scoreSeverity(score) : null}
      meter={has ? score / 100 : null}
      srText={has ? scoreWord(score) : why}
      to={to}
      tip={why ?? (tip && has ? `${scoreWord(score)} · ${tip}` : tip)}
    />
  )
}
