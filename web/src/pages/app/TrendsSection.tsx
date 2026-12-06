// TrendsSection: the "Trends" block of the app Overview. The time range (TimeRangeTabs: the 30, 90
// and 365 days /api/apps/:id/trends answers), the score of each report group over time, open issues
// (one line, all severities or the one picked in the drop-down, with the count now and how it moved
// beside the title) and daily uptime. Time to fix sits folded under the charts: one plain line,
// with the numbers behind it (median and average days from first seen to fixed, how many, per
// severity, and the age of the oldest open fix-now issue) on click. One card, no cards inside it.
// Fewer than two reports shows the empty state instead.
// Uses: lucide-react, hooks.useTrends, TrendCharts, lib/openTrend, ui/chip-tabs, ui/card, ui/select,
// ui/skeleton, QueryError, lib/utils. Used by: OverviewPage.
import { ChevronDown } from 'lucide-react'
import { useId, useState } from 'react'
import { useTrends } from '@/api/hooks'
import type { FixStats, OpenPoint, TrendsData } from '@/api/types'
import { ChartEmpty } from '@/components/ChartEmpty'
import { GroupScoreChart, OpenIssuesChart, UptimeChart } from '@/components/TrendCharts'
import { QueryError } from '@/components/QueryError'
import { Skeleton } from '@/components/ui/skeleton'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { TimeRangeTabs } from '@/components/ui/chip-tabs'
import { Select } from '@/components/ui/select'
import { type OpenPick, openNow } from '@/lib/openTrend'
import { cn } from '@/lib/utils'

/** What the API answers: it treats any other value as 30. */
const PERIODS = [30, 90, 365] as const
const GROUPS = [
  ['security', 'Security'],
  ['exposure', 'Exposure'],
  ['speed', 'Speed'],
  ['email', 'Email and domain'],
] as const
const SEVERITIES = [
  ['critical', 'Fix now'],
  ['medium', 'Fix soon'],
  ['info', 'Good to know'],
] as const

const num = (n: number | null | undefined) => (n === null || n === undefined ? '-' : `${n}`)
const inDays = (n: number | null | undefined) =>
  n === null || n === undefined ? '-' : `${n} ${n === 1 ? 'day' : 'days'}`

/** The one line: how long a fix usually takes, in round words. */
function fixLine(s: FixStats): string {
  if (s.count === 0 || s.median_days === null) return 'No issues fixed in this period'
  if (s.median_days < 1) return 'Issues get fixed in less than a day'
  const days = Math.round(s.median_days)
  return `Issues get fixed in about ${days} ${days === 1 ? 'day' : 'days'}`
}

function FixRow({ label, stats }: { label: string; stats: FixStats }) {
  const none = stats.count === 0
  return (
    <tr className="[&>td]:border-t [&>td]:border-line [&>td]:py-1.5">
      <td>{label}</td>
      <td>{none ? '-' : inDays(stats.median_days)}</td>
      <td>{none ? '-' : inDays(stats.average_days)}</td>
      <td>{num(stats.count)}</td>
    </tr>
  )
}

function TimeToFix({ ttf }: { ttf: TrendsData['time_to_fix'] }) {
  const [open, setOpen] = useState(false)
  const panel = useId()
  return (
    <div className="border-t border-line">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={panel}
        onClick={() => setOpen(!open)}
        className="flex w-full cursor-pointer items-center gap-3 px-5 py-3 text-left text-sm hover:bg-hover"
      >
        <span className="text-muted">Time to fix</span>
        <span className="font-medium">{fixLine(ttf.overall)}</span>
        <ChevronDown
          aria-hidden
          className={cn('ml-auto size-4 text-muted transition-transform', open && 'rotate-180')}
        />
      </button>
      {open && (
        <div id={panel} className="px-5 pb-4 text-sm">
          <table className="w-full max-w-xl border-collapse text-left">
            <thead>
              <tr className="text-xs text-muted [&>th]:pb-1.5 [&>th]:font-normal">
                <th scope="col">Issues</th>
                <th scope="col">Usually (median)</th>
                <th scope="col">Average</th>
                <th scope="col">Fixed</th>
              </tr>
            </thead>
            <tbody>
              <FixRow label="All" stats={ttf.overall} />
              {SEVERITIES.map(([key, label]) => (
                <FixRow key={key} label={label} stats={ttf.by_severity[key]} />
              ))}
            </tbody>
          </table>
          <p className="mt-3 text-muted">
            {ttf.oldest_open_critical_days === null
              ? 'No fix-now issue is open.'
              : `Oldest open fix-now issue: ${inDays(ttf.oldest_open_critical_days)}.`}
          </p>
        </div>
      )}
    </div>
  )
}

const PICKS: { value: OpenPick; label: string }[] = [
  { value: 'all', label: 'All severities' },
  { value: 'critical', label: 'Critical' },
  { value: 'medium', label: 'Medium' },
  { value: 'info', label: 'Info' },
]

/** Open issues: the count after the last report, large, how it moved over the range, and one line
 *  for all of them or the severity picked. */
function OpenIssues({ points, days }: { points: OpenPoint[]; days: number }) {
  const [pick, setPick] = useState<OpenPick>('all')
  const now = openNow(points, pick, days)
  return (
    <div>
      <div className="mb-3 flex items-center justify-between gap-3">
        <div className="flex items-baseline gap-3">
          <h3 className="text-sm font-medium">Open issues</h3>
          {now && (
            <>
              <span className="font-heading text-display leading-none font-extrabold tabular-nums">
                {now.count}
              </span>
              <span className="text-meta text-muted">{now.line}</span>
            </>
          )}
        </div>
        <Select
          size="sm"
          className="w-40"
          aria-label="Which issues"
          value={pick}
          onValueChange={(v) => setPick(v as OpenPick)}
          options={PICKS}
        />
      </div>
      <OpenIssuesChart points={points} pick={pick} />
    </div>
  )
}

export function TrendsSection({ appId }: { appId: number }) {
  const [days, setDays] = useState<30 | 90 | 365>(30)
  const trends = useTrends(appId, days)
  const t = trends.data
  const ttf = t?.time_to_fix

  return (
    <section aria-label="Trends">
      <Card>
        <CardHeader>
          <CardTitle>Trends</CardTitle>
          <TimeRangeTabs ranges={PERIODS} value={days} onChange={setDays} />
        </CardHeader>
        {trends.isLoading ? (
          <CardBody aria-busy="true" aria-label="Loading" className="space-y-3">
            <Skeleton className="h-40 w-full" />
            <Skeleton className="h-4 w-1/3" />
          </CardBody>
        ) : trends.isError && !t ? (
          <QueryError query={trends} what="the trends" bare />
        ) : t && t.reports < 2 ? (
          <CardBody>
            <div className="h-40">
              <ChartEmpty>Trends show after the second report</ChartEmpty>
            </div>
          </CardBody>
        ) : t && ttf ? (
          <>
            <CardBody className="space-y-8">
              <div>
                <h3 className="mb-3 text-sm font-medium">Score over time</h3>
                <div className="grid grid-cols-2 gap-x-8 gap-y-5">
                  {GROUPS.map(([key, label]) => (
                    <div key={key}>
                      <div className="mb-1.5 text-meta text-muted">{label}</div>
                      <GroupScoreChart points={t.scores} group={key} label={label} />
                    </div>
                  ))}
                </div>
              </div>

              <OpenIssues points={t.open_issues} days={t.days} />

              <div>
                <h3 className="mb-3 text-sm font-medium">
                  Uptime per day
                  {t.uptime.percent !== null && (
                    <span className="ml-2 font-normal text-muted">{t.uptime.percent}% overall</span>
                  )}
                </h3>
                {t.uptime.available ? (
                  <UptimeChart days={t.uptime.days} />
                ) : (
                  <p className="text-xs text-muted">
                    The uptime monitor can't be reached right now.
                  </p>
                )}
                {days > t.uptime.covers_days && (
                  <p className="mt-1 text-xs text-muted">
                    The uptime monitor keeps the last {t.uptime.covers_days} days.
                  </p>
                )}
              </div>
            </CardBody>
            <TimeToFix ttf={ttf} />
          </>
        ) : null}
      </Card>
    </section>
  )
}
