// UptimeDaysCard: the uptime strip as a card: one square per day, the colour key, the first and
// last date and the response time. `to` makes it the Overview's copy: "Uptime" with the range's
// uptime and average response time beside the title, the Last 7 / 30 / 90 days tabs (with
// `onDays`) and a link to the Uptime and SSL page. Without it the card is that page's own, 30 days.
// Uses: UptimeStrip, SeverityBadge (dot), ui/card, ui/chip-tabs, lib/uptime, react-router.
// Used by: UptimePage, OverviewPage.
import { ArrowRight } from 'lucide-react'
import { Link } from 'react-router'
import type { UptimeData, UptimeDays } from '@/api/types'
import { SeverityDot } from '@/components/SeverityBadge'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { TimeRangeTabs } from '@/components/ui/chip-tabs'
import { UptimeStrip } from '@/components/UptimeStrip'
import { formatUptime } from '@/lib/uptime'

const KEY = [
  ['ok', 'Up'],
  ['medium', 'Short outage'],
  ['critical', 'Down'],
] as const
const RANGES = [7, 30, 90] as const

function Key() {
  return (
    <span className="flex items-center gap-4 text-meta text-muted">
      {KEY.map(([severity, word]) => (
        <span key={severity} className="inline-flex items-center gap-1.5">
          <SeverityDot severity={severity} /> {word}
        </span>
      ))}
    </span>
  )
}

/** "99.95% · response time 184 ms" for the range shown; a 90-day range's response time is the
 *  last 30 days' (all Gatus keeps), and says so. */
export function rangeFigures(up: UptimeData, days: UptimeDays): string {
  const period = up.period?.days === days ? up.period : undefined
  const fraction = period ? period.uptime : days === 30 ? up.uptime?.['30d'] : undefined
  const ms = period?.response_time_ms ?? up.response_time_ms
  const parts = fraction !== null && fraction !== undefined ? [formatUptime(fraction)] : []
  if (ms !== null && ms !== undefined) {
    const shorter = period && period.response_time_ms !== null && period.response_days < days
    parts.push(`response time ${ms} ms${shorter ? ` (last ${period.response_days} days)` : ''}`)
  }
  return parts.join(' · ')
}

export function UptimeDaysCard({
  up,
  to,
  days = 30,
  onDays,
}: {
  up: UptimeData
  to?: string
  days?: UptimeDays
  onDays?: (days: UptimeDays) => void
}) {
  const list = up.days ?? []
  if (!to)
    return (
      <Card role="region" aria-label="Uptime, last 30 days">
        <CardHeader>
          <CardTitle>Last 30 days</CardTitle>
          <Key />
        </CardHeader>
        <CardBody>
          <UptimeStrip days={list} barClassName="h-12" />
          <div className="mt-2 flex justify-between text-meta text-muted">
            <span>{list[0]?.date}</span>
            <span>
              Response time {up.response_time_ms !== null ? `${up.response_time_ms} ms` : 'unknown'}
            </span>
            <span>{list[list.length - 1]?.date}</span>
          </div>
          {!up.healthy && (up.errors?.length ?? 0) > 0 && (
            <p className="mt-3 font-mono text-meta text-critical">{up.errors?.join('; ')}</p>
          )}
        </CardBody>
      </Card>
    )
  const figures = rangeFigures(up, days)
  const day = (iso: string | undefined) =>
    iso
      ? new Date(`${iso}T00:00:00`).toLocaleDateString(undefined, {
          day: 'numeric',
          month: 'short',
        })
      : ''
  return (
    <Card role="region" aria-label="Uptime">
      <CardHeader>
        <span className="flex items-baseline gap-3">
          <CardTitle>Uptime</CardTitle>
          {figures && <span className="text-table text-muted tabular-nums">{figures}</span>}
        </span>
        <span className="flex items-center gap-4">
          {onDays && <TimeRangeTabs ranges={RANGES} value={days} onChange={onDays} />}
          <Link to={to} className="inline-flex items-center gap-1 text-meta text-fg">
            Uptime and SSL <ArrowRight className="size-3.5" aria-hidden />
          </Link>
        </span>
      </CardHeader>
      <CardBody>
        <UptimeStrip days={list} barClassName="h-10" />
        <div className="mt-2 flex items-center justify-between text-meta text-muted">
          <span className="font-mono">{day(list[0]?.date)}</span>
          <Key />
          <span className="font-mono">{day(list[list.length - 1]?.date)}</span>
        </div>
        {!up.healthy && (up.errors?.length ?? 0) > 0 && (
          <p className="mt-3 font-mono text-meta text-critical">{up.errors?.join('; ')}</p>
        )}
      </CardBody>
    </Card>
  )
}
