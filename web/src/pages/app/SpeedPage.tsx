// SpeedPage (/apps/:id/speed): each tested page is an accordion. Closed, it shows the address and
// three small figures (score, LCP, CLS); open, the latest PageSpeed score and Core Web Vitals (lab,
// mobile), real-visitor CrUX numbers when Google has them, the score history chart with its time
// range and the biggest savings. A single page starts open. Then the app's open speed issues
// (ticked in bulk or marked as expected, like any issue).
// A repo-only app (no website) gets NoWebsite instead.
// Uses: NoWebsite, Ago, hooks.useSpeed, hooks.useIssues, IssueList, ScoreChart (Recharts), StatStrip,
// ui/chip-tabs, lib/vitals, EmptyState, QueryError.
// Used by: src/App.tsx routes.
import { ChevronRight, Gauge } from 'lucide-react'
import { useId, useState } from 'react'
import { useIssues, useSpeed } from '@/api/hooks'
import type { CruxMetrics, Severity, SpeedPage } from '@/api/types'
import { EmptyState } from '@/components/EmptyState'
import { IntegrationsLink } from '@/components/IntegrationsLink'
import { IssueList } from '@/components/IssueList'
import { PageHeader } from '@/components/PageHeader'
import { QueryError } from '@/components/QueryError'
import { ScoreChart } from '@/components/ScoreChart'
import { scoreSeverity, scoreWord } from '@/components/ScoreTile'
import { SeverityDot } from '@/components/SeverityBadge'
import { CardSkeleton, StripSkeleton } from '@/components/skeletons'
import { AreaStatCell, StatCell, StatStrip } from '@/components/StatStrip'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { TimeRangeTabs } from '@/components/ui/chip-tabs'
import {
  formatBytes,
  formatMetric,
  type Metric,
  rate,
  RATING_LABEL,
  RATING_SEVERITY,
} from '@/lib/vitals'
import { Ago } from '@/components/Ago'
import { ago, cn } from '@/lib/utils'
import { useAppContext } from './AppLayout'
import { NoWebsite } from './NoWebsite'

function VitalCell({
  label,
  metric,
  value,
}: {
  label: string
  metric: Metric
  value: number | null | undefined
}) {
  const rating = rate(metric, value)
  if (rating === null || value === null || value === undefined)
    return <StatCell label={label} value={null} severity={null} />
  return (
    <StatCell
      label={label}
      value={formatMetric(metric, value)}
      unit={RATING_LABEL[rating]}
      severity={RATING_SEVERITY[rating]}
    />
  )
}

const CRUX: [string, Metric, string][] = [
  ['largest_contentful_paint', 'lcp', 'LCP'],
  ['interaction_to_next_paint', 'inp', 'INP'],
  ['cumulative_layout_shift', 'cls', 'CLS'],
]

function cruxValue(m: CruxMetrics, key: string): number | null {
  const p75 = m[key]?.percentiles?.p75
  return p75 === undefined ? null : Number(p75)
}

function CruxRow({ metrics }: { metrics: CruxMetrics }) {
  return (
    <StatStrip>
      {CRUX.map(([key, metric, label]) => (
        <VitalCell
          key={key}
          label={`${label} (real visitors)`}
          metric={metric}
          value={cruxValue(metrics, key)}
        />
      ))}
    </StatStrip>
  )
}

const HISTORY_RANGES = [7, 30, 90] as const
const DAY_MS = 86_400_000

function lastDays(history: SpeedPage['history'], days: number): SpeedPage['history'] {
  const since = Date.now() - days * DAY_MS
  return history.filter((r) => new Date(r.at).getTime() >= since)
}

function ScoreHistory({ page, bytes }: { page: SpeedPage; bytes?: number | null }) {
  const [days, setDays] = useState<(typeof HISTORY_RANGES)[number]>(30)
  const shown = lastDays(page.history, days)
  const any = page.history.length >= 2
  return (
    <Card>
      <CardHeader>
        <CardTitle>Score history</CardTitle>
        <span className="text-xs text-muted">
          {shown.length} test{shown.length === 1 ? '' : 's'}
          {bytes ? `, page weight ${formatBytes(bytes)}` : ''}
        </span>
        {any && (
          <div className="ml-auto">
            <TimeRangeTabs ranges={HISTORY_RANGES} value={days} onChange={setDays} />
          </div>
        )}
      </CardHeader>
      <CardBody>
        {!any ? (
          <p className="text-sm text-muted">
            The chart needs two tests. The next report adds a point.
          </p>
        ) : shown.length < 2 ? (
          <p className="text-sm text-muted">
            Fewer than two tests in this range. Pick a longer one.
          </p>
        ) : (
          <ScoreChart history={shown} />
        )}
      </CardBody>
    </Card>
  )
}

/** One small figure in a closed page's row: a dot for how good it is, the name, the number. */
function Mini({
  label,
  value,
  severity,
  word,
}: {
  label: string
  value: string | null
  severity: Severity | null
  /** "Good", "Needs work" or "Poor", for screen readers. */
  word?: string
}) {
  return (
    <span className="flex w-28 shrink-0 items-center gap-1.5 text-meta text-muted">
      {severity ? (
        <SeverityDot severity={severity} />
      ) : (
        <span aria-hidden className="inline-block size-2 shrink-0 rounded-full bg-muted" />
      )}
      {label}
      <span className="font-mono text-table font-medium text-fg tabular-nums">{value ?? '–'}</span>
      {word && <span className="sr-only">{word}</span>}
    </span>
  )
}

function MiniVital({
  label,
  metric,
  value,
}: {
  label: string
  metric: Metric
  value: number | null
}) {
  const rating = rate(metric, value)
  if (rating === null || value === null) return <Mini label={label} value={null} severity={null} />
  return (
    <Mini
      label={label}
      value={formatMetric(metric, value)}
      severity={RATING_SEVERITY[rating]}
      word={RATING_LABEL[rating]}
    />
  )
}

/** One tested page as an accordion: closed, its address and three figures that say how bad it is;
 *  open, every metric, real visitors, the score history and the biggest savings. */
function PageSection({
  page,
  crux,
  startOpen,
}: {
  page: SpeedPage
  crux: CruxMetrics | null | undefined
  startOpen: boolean
}) {
  const [open, setOpen] = useState(startOpen)
  const id = useId()
  const l = page.latest
  const opportunities = l?.opportunities ?? []
  return (
    <section aria-label={page.url}>
      <h3 className="font-sans font-normal">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={id}
          onClick={() => setOpen(!open)}
          className="surface flex min-h-13 w-full cursor-pointer items-center gap-4 rounded-lg border border-line px-5 py-2.5 text-left hover:border-muted"
        >
          <ChevronRight
            className={cn('size-4 shrink-0 text-muted transition-transform', open && 'rotate-90')}
            aria-hidden
          />
          <span className="min-w-0 flex-1 truncate font-mono text-table">{page.url}</span>
          {l ? (
            <>
              <Mini
                label="Score"
                value={l.score === null ? null : String(l.score)}
                severity={l.score === null ? null : scoreSeverity(l.score)}
                word={l.score === null ? undefined : scoreWord(l.score)}
              />
              <MiniVital label="LCP" metric="lcp" value={l.lcp_ms} />
              <MiniVital label="CLS" metric="cls" value={l.cls} />
              <span className="w-32 shrink-0 text-right text-meta text-muted">
                Tested <Ago iso={l.at} />
              </span>
            </>
          ) : (
            <span className="shrink-0 text-meta text-muted">No test has finished yet</span>
          )}
        </button>
      </h3>
      {open && l && (
        <div id={id} className="space-y-4 pt-4 pb-4">
          <StatStrip>
            <AreaStatCell label="Score (mobile)" score={l.score} />
            <VitalCell label="LCP" metric="lcp" value={l.lcp_ms} />
            <VitalCell label="TBT" metric="tbt" value={l.tbt_ms} />
            <VitalCell label="CLS" metric="cls" value={l.cls} />
            <VitalCell label="FCP" metric="fcp" value={l.fcp_ms} />
          </StatStrip>
          {crux && <CruxRow metrics={crux} />}
          <ScoreHistory page={page} bytes={l.total_bytes} />
          {opportunities.length > 0 && (
            <Card>
              <CardHeader>
                <CardTitle>Biggest savings</CardTitle>
              </CardHeader>
              {opportunities.slice(0, 5).map((o) => (
                <div
                  key={o.id}
                  className="flex items-center gap-4 border-b border-line px-5 py-3 text-sm last:border-b-0"
                >
                  <span className="min-w-0 flex-1 truncate">{o.title}</span>
                  <span className="shrink-0 font-mono text-xs text-muted">
                    {(o.savings_ms / 1000).toFixed(1)} s
                  </span>
                </div>
              ))}
            </Card>
          )}
        </div>
      )}
    </section>
  )
}

export default function SpeedPage() {
  const app = useAppContext()
  if (!app.url) return <NoWebsite app={app} title="Speed" />
  return <SpeedPageContent />
}

function SpeedPageContent() {
  const app = useAppContext()
  const speed = useSpeed(app.id)
  const issues = useIssues({ app_id: app.id, category: ['speed'] })
  const d = speed.data
  const hasRuns = d?.pages.some((p) => p.latest) ?? false

  return (
    <div className="max-w-5xl space-y-8">
      <PageHeader
        title="Speed"
        subtitle={
          d?.checked_at
            ? `${app.host}. Lab tests on phones, median of 3 runs, checked ${ago(d.checked_at)}.`
            : app.host
        }
      />
      {speed.isLoading && (
        <>
          <StripSkeleton count={5} />
          <CardSkeleton lines={5} />
        </>
      )}
      <QueryError query={speed} what="the speed tests" />
      {d && !hasRuns && (
        <EmptyState
          tone={d.skipped ? 'info' : d.errors.length > 0 ? 'error' : 'neutral'}
          icon={Gauge}
          title={d.skipped ? 'Add a Google API key to test speed' : 'No speed tests yet'}
          text={
            d.skipped
              ? 'Speed tests use Google PageSpeed Insights and need your own Google API key. Add it in Settings, then run a report.'
              : d.errors.length > 0
                ? `The last speed test failed: ${d.errors[0]}`
                : 'Run a report with the speed test to get the first numbers.'
          }
          action={
            d.skipped ? (
              <Button asChild>
                <IntegrationsLink id="google">Open the Google card</IntegrationsLink>
              </Button>
            ) : undefined
          }
        />
      )}
      {d && hasRuns && (
        <>
          {d.crux?.origin && (
            <section className="space-y-3">
              <h2 className="text-heading">Real visitors, whole app</h2>
              <p className="text-xs text-muted">
                Google Chrome UX Report: the slowest 25 percent of phone visits over 28 days.
              </p>
              <CruxRow metrics={d.crux.origin} />
            </section>
          )}
          <section className="space-y-2">
            <h2 className="mb-3 flex items-baseline gap-2.5 text-heading">
              Pages
              <span className="font-mono text-table font-normal text-muted">{d.pages.length}</span>
            </h2>
            {d.pages.map((p) => (
              <PageSection
                key={p.url}
                page={p}
                crux={d.crux?.pages?.[p.url]}
                startOpen={d.pages.length === 1}
              />
            ))}
          </section>
          <section className="space-y-3">
            <h2 className="text-heading">Open speed issues</h2>
            <IssueList
              items={issues.data?.items}
              loading={issues.isLoading}
              query={issues}
              emptyText="No open speed issues."
              compact
            />
          </section>
          {d.errors.length > 0 && (
            <p className="font-mono text-xs text-muted">Last run notes: {d.errors.join('; ')}</p>
          )}
        </>
      )}
    </div>
  )
}
