// ScoreTile: a label, a big number and, for a score or days left, a thin meter under the number
// filled in the score's colour (90+ green, 50-89 orange, <50 red). ScoreMeter is that meter, shared
// with StatStrip and the app panel. With `to` the whole tile is a link to its detail page, and `tip`
// is a one-line hint on hover and keyboard focus (what it is based on, how fresh). A row of figures
// uses StatStrip instead; this big tile is for a pair of facts, such as a certificate and a domain.
// Uses: ui/tooltip, react-router, src/lib/utils. Used by: Uptime and Email and domain pages; its
// score colours and meter also by StatStrip, AppPanel, Home, Exposure.
import { Link } from 'react-router'
import { Tooltip } from '@/components/ui/tooltip'
import type { Severity } from '@/api/types'
import { cn } from '@/lib/utils'

export function scoreSeverity(score: number): Severity {
  if (score >= 90) return 'ok'
  if (score >= 50) return 'medium'
  return 'critical'
}

export const scoreWord = (n: number) => (n >= 90 ? 'Good' : n >= 50 ? 'Needs work' : 'Poor')

/** How full the meter of days left is: 90 days or more is a full bar. */
export const daysFraction = (days: number) => Math.min(Math.max(days, 0) / 90, 1)

const FILL: Record<Severity, string> = {
  critical: 'bg-critical',
  medium: 'bg-medium',
  info: 'bg-info',
  ok: 'bg-ok',
}

/** A 4px bar filled to `fraction` (0 to 1) in the severity's colour; an empty track when there is
 * no data (fraction or severity null). Decoration only: the number beside it says the same. */
export function ScoreMeter({
  fraction,
  severity,
  className,
}: {
  fraction: number | null
  severity: Severity | null
  className?: string
}) {
  const width = fraction === null ? 0 : Math.round(Math.min(Math.max(fraction, 0), 1) * 100)
  return (
    <span
      aria-hidden
      data-testid="score-meter"
      className={cn('block h-1 overflow-hidden rounded-xs bg-track', className)}
    >
      {severity && fraction !== null && (
        <span
          data-testid="score-meter-fill"
          className={cn('block h-full rounded-xs', FILL[severity])}
          style={{ width: `${width}%` }}
        />
      )}
    </span>
  )
}

interface TileLink {
  /** The detail page the tile opens. */
  to?: string
  /** One line on hover and focus: what the tile is based on and how fresh it is. */
  tip?: string
}

export function ScoreTile({
  label,
  value,
  severity,
  meter,
  hint,
  className,
  to,
  tip,
}: {
  label: string
  value: number | string
  /** The meter's colour; null is no data (muted words, empty track). */
  severity: Severity | null
  /** How full the meter is (0 to 1), null for an empty track; leave it out for no meter (counts,
   * words). */
  meter?: number | null
  hint?: string
  className?: string
} & TileLink) {
  const body = (
    <>
      <div className="truncate text-xs text-muted">{label}</div>
      <div
        className={cn(
          'mt-1 font-heading leading-9 font-extrabold',
          severity === null ? 'text-base text-muted' : 'text-3xl',
        )}
      >
        {value}
      </div>
      {meter !== undefined && (
        <ScoreMeter fraction={meter} severity={severity} className="mt-2.5" />
      )}
      {hint && <div className="mt-1.5 truncate text-xs text-muted">{hint}</div>}
    </>
  )
  const box = cn('surface block rounded-lg border border-line px-5 py-4', className)
  if (!to) return <div className={box}>{body}</div>
  const link = (
    <Link
      to={to}
      className={cn(
        box,
        'text-fg no-underline hover:border-muted hover:bg-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus',
      )}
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
