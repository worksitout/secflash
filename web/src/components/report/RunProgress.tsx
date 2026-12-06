// The top of a report that isn't a finished write-up. RunProgress, while the run is queued or
// running: breadcrumb, the app's domain and the start, a live line (status; queued: its place in
// the queue and rough wait; running: checks finished of all, the time since it started, ticking
// each second, and the worker's progress text), each
// check as a chip with its state (queued, running, done, failed) and Cancel. The page shows the
// finished groups under it and swaps it for the normal report head when the run ends.
// RunNothing, a run where no check finished (cancelled first, or every check failed): what
// happened to each check in the report's own words, the ones that never ran, Run details, Retry
// and Delete.
// Uses: lucide-react, ScanActions, StatusBadge, LiveRegion, report (ReportHead, Outcome,
// RunDetails), lib/queueSpot, lib/utils, api/types, src/api/report. Used by: pages/reports/ReportPage.
import {
  Ban,
  Calendar,
  CircleCheck,
  CircleX,
  Clock,
  GitBranch,
  Globe,
  LoaderCircle,
  type LucideIcon,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import type { ReportData } from '@/api/report'
import type { ScanDetail } from '@/api/types'
import { LiveRegion } from '@/components/LiveRegion'
import { CancelScanButton, ScanActions } from '@/components/ScanActions'
import { StatusBadge } from '@/components/StatusBadge'
import { queueSpotText } from '@/lib/queueSpot'
import { cn, duration } from '@/lib/utils'
import { OutcomeNotice } from './Outcome'
import { ReportCrumbs, whereOf } from './ReportHead'
import { RunDetailsButton } from './RunDetails'
import { longDate } from './util'

const STATE: Record<string, { icon: LucideIcon; tone: string; word: string }> = {
  queued: { icon: Clock, tone: 'text-muted', word: 'queued' },
  running: { icon: LoaderCircle, tone: 'text-info animate-spin', word: 'running' },
  done: { icon: CircleCheck, tone: 'text-ok', word: 'done' },
  failed: { icon: CircleX, tone: 'text-critical', word: 'failed' },
  cancelled: { icon: Ban, tone: 'text-muted', word: 'cancelled' },
}

const ended = (status: string) => status === 'done' || status === 'failed'

/** Re-renders every second while `on`, so an elapsed time keeps counting. */
function useTick(on: boolean) {
  const [, setTick] = useState(0)
  useEffect(() => {
    if (!on) return
    const t = window.setInterval(() => setTick((n) => n + 1), 1000)
    return () => window.clearInterval(t)
  }, [on])
}

function Meta({ r }: { r: ReportData }) {
  return (
    <div className="mt-2 flex flex-wrap gap-x-3.5 gap-y-1 text-[0.8125rem] text-muted">
      <span className="inline-flex items-center gap-1.5">
        {r.app.url ? (
          <Globe className="size-3.5" aria-hidden />
        ) : (
          <GitBranch className="size-3.5" aria-hidden />
        )}
        {whereOf(r.app)}
      </span>
      <span className="inline-flex items-center gap-1.5">
        <Calendar className="size-3.5" aria-hidden />
        {longDate(r.scan.started_at ?? r.scan.created_at)}
      </span>
    </div>
  )
}

export function RunProgress({ r, scan }: { r: ReportData; scan: ScanDetail }) {
  useTick(true)
  const total = scan.jobs.length
  const done = scan.jobs.filter((j) => ended(j.status)).length
  const queued = scan.status === 'queued'
  const since = duration(scan.started_at, null)
  const spot = queueSpotText(scan.queue_position, scan.eta_seconds)
  const line = queued
    ? spot
      ? `${spot}.`
      : 'Waiting for the worker.'
    : `${done} of ${total} checks finished${since ? `, ${since} so far` : ''}.`
  return (
    <>
      {/* The elapsed time ticks; screen readers hear the checks and the status change only. */}
      <LiveRegion text={`Report ${scan.status}. ${done} of ${total} checks finished.`} />
      <ReportCrumbs r={r} />
      <header className="mb-5 flex items-start gap-6">
        <div>
          <h1 className="text-[1.75rem] leading-tight">
            {queued ? 'Report queued' : 'Report in progress'}
          </h1>
          <Meta r={r} />
        </div>
        <div className="ml-auto flex shrink-0 gap-2" data-no-print>
          <CancelScanButton scan={scan} />
        </div>
      </header>
      <section
        aria-label="Progress"
        className="surface mb-8 rounded-lg border border-line px-4 py-3.5"
        data-testid="run-progress"
      >
        <div className="flex flex-wrap items-center gap-3 text-[0.8438rem]">
          <StatusBadge status={scan.status} />
          <span>{line}</span>
        </div>
        {!queued && scan.progress && (
          <p className="mt-1.5 truncate font-mono text-xs text-muted">{scan.progress}</p>
        )}
        <ul className="mt-3 flex flex-wrap gap-2" aria-label="Checks">
          {scan.jobs.map((j, i) => {
            const st = STATE[j.status] ?? STATE.queued
            const Icon = st.icon
            return (
              <li
                key={`${j.kind}-${i}`}
                className="inline-flex h-7 items-center gap-1.5 rounded-md border border-line bg-raised px-2.5 text-xs"
              >
                <Icon className={cn('size-3.5', st.tone)} aria-hidden />
                {j.label}
                <span className="sr-only">: {st.word}</span>
              </li>
            )
          })}
        </ul>
      </section>
    </>
  )
}

export function RunNothing({ r, scan }: { r: ReportData; scan: ScanDetail }) {
  const cancelled = scan.status === 'cancelled'
  const notRun = scan.jobs.filter((j) => !ended(j.status))
  return (
    <>
      <ReportCrumbs r={r} />
      <header className="mb-5 flex items-start gap-6">
        <div>
          <h1 className="text-[1.75rem] leading-tight">No results</h1>
          <Meta r={r} />
          <p className="mt-2 text-[0.8438rem]">
            {cancelled
              ? 'This report was cancelled before any check finished.'
              : 'None of the checks in this report finished.'}{' '}
            <span className="text-muted">Retry runs the same checks again.</span>
          </p>
        </div>
        <div className="ml-auto flex shrink-0 gap-2" data-no-print>
          <RunDetailsButton scanId={scan.id} />
          <ScanActions scan={scan} afterDelete={`/apps/${r.app.id}/reports`} />
        </div>
      </header>
      {scan.error && (
        <p role="note" className="mb-4 font-mono text-xs break-words text-critical">
          {scan.error}
        </p>
      )}
      {r.ran.length > 0 && (
        <section aria-label="What failed" className="mb-6">
          <div className="surface divide-y divide-line overflow-hidden rounded-lg border border-line">
            {r.ran.map((x) => (
              <div key={x.kind}>
                <div className="px-4 pt-3 text-xs font-medium text-muted">{x.label}</div>
                <OutcomeNotice outcome={x.outcome} appId={r.app.id} />
              </div>
            ))}
          </div>
        </section>
      )}
      {notRun.length > 0 && (
        <p className="mb-6 text-[0.8438rem] text-muted">
          Didn’t run: {notRun.map((j) => j.label).join(', ')}.
        </p>
      )}
    </>
  )
}
