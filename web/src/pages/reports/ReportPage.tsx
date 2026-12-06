// ReportPage (/reports/:id): one report, the only page a scan has, shaped by what ran in it (see
// api/app/services/reports.py). Full report: calm head, host-block
// note, overview (overall score, severity counts that jump to a finding, summary), Fix first, a tab
// per group that ran (a compact sticky bar once scrolled, where a pick scrolls back to that group's
// top just under the bar; no tab bar for one group; the Security head, or Exposure's without
// Security, has the OWASP Top 10 line), the open group's subgroups with findings as
// one-line rows that open the issue panel (report/ReportSheet), then not-checked groups, next steps,
// changes since the previous report (each line jumps to its finding), What ran and About the codes. A re-check or a one-check report gets the
// compact report. Export (report/ReportExportMenu) makes a PDF file on the server (full, or the
// version for customers), opens the browser's print window (print styles expand every group and
// finding), or downloads JSON, CSV (open issues) or Markdown. ReportBody is also what the PDF's
// print page shows (pages/render). "Run details" shows how each check ran,
// with Retry and Delete.
// While the run is queued or running the report fills in live: the progress head (report/
// RunProgress) on top and each group once its checks are done. The run's status polls every 2 s
// (hooks.useScan); the report is fetched again whenever a check ends, so it turns into the full
// report without a reload. A run where no check finished shows what failed, Retry and Delete
// (RunNothing). An unknown ID shows "Report not found".
// The open row and the jump highlight live in report/state, so opening a row or switching a tab
// re-renders only what changed. A jump (severity list, Fix first, What changed) moves to the row's
// tab and device and opens its panel.
// Uses: hooks (useReport, useScan), report/*, src/api/report, NotFound,
// lib/reportActions, lib/scanStatus, lib/scrollUnder.
// Used by: App.tsx, pages/render/RenderPage (ReportBody).
import { SearchX } from 'lucide-react'
import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useParams } from 'react-router'
import { ApiError } from '@/api/client'
import { useReport, useScan } from '@/api/hooks'
import type { ReportData } from '@/api/report'
import type { ScanDetail } from '@/api/types'
import { CompactReport } from '@/components/report/CompactReport'
import { FixFirst } from '@/components/report/FixFirst'
import { GroupPanel } from '@/components/report/GroupPanel'
import { GroupTabs } from '@/components/report/GroupTabs'

import { Overview } from '@/components/report/Overview'
import { ReportBottom } from '@/components/report/ReportBottom'
import { ReportExportMenu } from '@/components/report/ReportExportMenu'
import { ReportHead } from '@/components/report/ReportHead'
import { ReportSheet } from '@/components/report/ReportSheet'
import { RunDetailsButton } from '@/components/report/RunDetails'
import { RunNothing, RunProgress } from '@/components/report/RunProgress'
import { ReportStateProvider, useReportState } from '@/components/report/state'
import { allRows, rowDomId, shortDate, subsOf } from '@/components/report/util'
import { EmptyState } from '@/components/EmptyState'
import { DetailError } from '@/components/NotFound'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { ReportActions } from '@/lib/reportActions'
import { isLiveStatus } from '@/lib/scanStatus'
import { scrollUnder } from '@/lib/scrollUnder'

const ended = (status: string) => status === 'done' || status === 'failed'

function Waiting({ one }: { one?: boolean }) {
  return (
    <p className="text-[0.8438rem] text-muted">
      {one
        ? 'The result shows here when the check finishes.'
        : 'Each group shows here as soon as its checks have finished.'}
    </p>
  )
}

/** The full report. With `head` (the live progress head) it is the report filling in: only the
 * finished groups, no overview, Fix first or the parts below the groups. */
export function ReportView({ r, head }: { r: ReportData; head?: ReactNode }) {
  const groups = r.groups
  const { open, flash } = useReportState()
  const [picked, setTab] = useState(groups[0]?.key ?? '')
  // A live report gains groups as it goes; until one is picked, the first one is open.
  const tab = groups.some((g) => g.key === picked) ? picked : (groups[0]?.key ?? '')
  const [device, setDevice] = useState('mobile')
  const [jumpTo, setJumpTo] = useState<{ key: string } | null>(null)
  // A fresh object each pick, so picking the open tab again still scrolls.
  const [scrollTo, setScrollTo] = useState<{ key: string } | null>(null)
  const since = r.previous ? shortDate(r.previous.finished_at) : null
  const rows = useMemo(() => allRows(r), [r])
  // A row on both devices is one key: the panel shows it as the device on screen has it.
  const findRow = useCallback(
    (key: string) => {
      const hit = rows.find((x) => x.row.key === key)
      if (!hit) return undefined
      const group = groups.find((g) => g.key === hit.group)
      const here = group && subsOf(group, device).flatMap((s) => s.rows)
      return here?.find((x) => x.key === key) ?? hit.row
    },
    [rows, groups, device],
  )

  useEffect(() => {
    if (!jumpTo) return
    const go = () =>
      document.getElementById(rowDomId(jumpTo.key))?.scrollIntoView?.({ block: 'start' })
    go()
    // Keyboard users land on the row they jumped to.
    document
      .getElementById(rowDomId(jumpTo.key))
      ?.querySelector<HTMLButtonElement>('button[aria-expanded]')
      ?.focus({ preventScroll: true })
    // The tab bar shrinks once it sticks, which moves the page; land on the row again after it.
    const again = window.setTimeout(go, 120)
    const off = window.setTimeout(() => flash.set(null), 1600)
    return () => {
      window.clearTimeout(again)
      window.clearTimeout(off)
    }
  }, [jumpTo, flash])

  const jump = useCallback(
    (key: string) => {
      const hit = rows.find((x) => x.row.key === key)
      if (!hit) return
      setTab(hit.group)
      if (hit.device) setDevice(hit.device)
      open.set(key)
      flash.set(key)
      setJumpTo({ key })
    },
    [rows, open, flash],
  )
  // A pick from the compact sticky bar (the page is scrolled down) also brings the group's top
  // back into view, just under the bar; that includes the tab already open. It waits for the
  // render, since the picked panel is hidden until then.
  const pick = useCallback((key: string, stuck: boolean) => {
    setTab(key)
    if (stuck) setScrollTo({ key })
  }, [])
  useEffect(() => {
    if (!scrollTo) return
    const el = document.getElementById(`panel-${scrollTo.key}`)
    if (el) scrollUnder(el, document.querySelector<HTMLElement>('[data-report-tabs]'))
  }, [scrollTo])

  // The parts above and below the tabs don't depend on the tab, device or open row.
  const top = useMemo(
    () => (
      <>
        <ReportHead r={r} title={r.report.title} />
        <Overview r={r} since={since} onJump={jump} />
        <FixFirst r={r} onJump={jump} />
      </>
    ),
    [r, since, jump],
  )
  const tabbed = groups.length > 1
  const bottom = useMemo(
    () => <ReportBottom r={r} onJump={jump} divider={tabbed} />,
    [r, jump, tabbed],
  )
  // The OWASP Top 10 line sits in the Security head, or Exposure's when Security didn't run.
  const owaspGroup = (
    groups.find((g) => g.key === 'security') ?? groups.find((g) => g.key === 'exposure')
  )?.key

  return (
    <>
      {head ?? top}
      {groups.length > 1 && <GroupTabs groups={groups} active={tab} onPick={pick} />}
      {groups.length === 0 &&
        (head ? (
          <Waiting />
        ) : (
          <p className="text-[0.8438rem] text-muted">
            None of this report’s checks belong to a group.
          </p>
        ))}
      {groups.map((g) => (
        <GroupPanel
          key={g.key}
          group={g}
          device={g.devices ? device : ''}
          onDevice={setDevice}
          appId={r.app.id}
          appUrl={r.app.url ?? r.app.repo ?? ''}
          since={since}
          active={g.key === tab || groups.length === 1}
          tabbed={groups.length > 1}
          owasp={g.key === owaspGroup ? r.owasp : undefined}
        />
      ))}
      {!head && bottom}
      <ReportSheet find={findRow} appUrl={r.app.url ?? r.app.repo ?? ''} />
    </>
  )
}

/** The report. `progress` (the live progress head) while its run is queued or running. */
export function ReportBody({ r, progress }: { r: ReportData; progress?: ReactNode }) {
  const compact = r.report.mode === 'compact'
  let body: ReactNode
  if (progress && compact)
    body = (
      <>
        {progress}
        <Waiting one />
      </>
    )
  else if (compact) body = <CompactReport r={r} />
  else body = <ReportView r={r} head={progress} />
  return (
    <ReportStateProvider>
      <article className="report mx-auto max-w-[1040px] pb-24">{body}</article>
    </ReportStateProvider>
  )
}

/** Fetch the report again whenever the run moves on (its status changes or another check ends):
 * the live report fills in, and the last fetch turns it into the full report. Once per change. */
function useFollowRun(
  r: ReportData | undefined,
  s: ScanDetail | undefined,
  refetch: () => unknown,
) {
  const kinds = s ? new Set(s.jobs.filter((j) => ended(j.status)).map((j) => j.kind)).size : 0
  const want = s ? `${s.status}:${kinds}` : ''
  const have = r ? `${r.scan.status}:${r.ran.length}` : ''
  const asked = useRef('')
  useEffect(() => {
    if (!want || !have || want === have || asked.current === want) return
    asked.current = want
    void refetch()
  }, [want, have, refetch])
}

export default function ReportPage() {
  const id = Number(useParams().id)
  const report = useReport(id)
  const scan = useScan(id)
  const r = report.data
  const s = scan.data
  useFollowRun(r, s, report.refetch)

  if (report.isLoading) return <CardSkeleton lines={8} />
  if (report.error instanceof ApiError && report.error.status === 404)
    return (
      <EmptyState
        icon={SearchX}
        title="Report not found"
        text="It was deleted, or the address is wrong. Its issues are still on the Issues page."
        action={
          <Button asChild variant="secondary">
            <Link to="/reports">Back to Reports</Link>
          </Button>
        }
      />
    )
  if (!r)
    return (
      <DetailError query={report} noun="report" back={{ to: '/reports', label: 'All reports' }} />
    )
  const live = isLiveStatus(r.scan.status)
  // A live, failed or cancelled report needs its run's checks before it can be shown.
  if ((live || r.scan.status !== 'done') && scan.isLoading) return <CardSkeleton lines={8} />
  if (live && !s)
    return (
      <DetailError query={scan} noun="report" back={{ to: '/reports', label: 'All reports' }} />
    )
  if (!live && s && !s.jobs.some((j) => j.status === 'done'))
    return (
      <article className="report mx-auto max-w-[1040px] pb-24">
        <RunNothing r={r} scan={s} />
      </article>
    )
  return (
    <ReportActions.Provider
      value={
        <>
          <RunDetailsButton scanId={id} />
          {ended(r.scan.status) && <ReportExportMenu scanId={id} />}
        </>
      }
    >
      <ReportBody r={r} progress={live && s ? <RunProgress r={r} scan={s} /> : undefined} />
    </ReportActions.Provider>
  )
}
