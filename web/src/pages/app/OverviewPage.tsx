// OverviewPage (/apps/:id/overview): New report (or Run first report), one compact strip of scores
// (Security, Speed, Uptime, Email, Exposure, SSL days left) and open issue counts, each a link to
// its page or the filtered Issues list with a one-line hint of what it's based on, the open issues
// 10 at a time (Pager), recent reports with live status (the first one running links to its live
// report), the uptime card (UptimeDaysCard, Last 7 / 30 / 90 days), the Timeline card (AppTimeline:
// the score with deploys, issues or changes on one axis) and under it the Trends block
// (TrendsSection). Reports and issues refresh on their own while one is queued or running.
// With no repo, the header says "Repo: not linked · Link" (to App settings' GitHub repo block);
// while the app's alerts are muted it says "Alerts muted" (to App settings' Alerts block). The
// address line is AppAddress: a repo-only app shows its repo there.
// Uses: Ago, LiveRegion, hooks, StatStrip, ScoreTile (daysFraction), lib/tileTips, IssueList,
// Pager, ScanRow, EmptyState, QueryError, RepoLink, AppTimeline, TrendsSection, UptimeDaysCard,
// AlertsMuteBlock (MutedNote).
// Used by: src/App.tsx routes.
import { Radar } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router'
import { useIssues, useRefreshAll, useScans, useAppSummary, useUptime } from '@/api/hooks'
import type { UptimeDays } from '@/api/types'
import { EmptyState } from '@/components/EmptyState'
import { IssueList } from '@/components/IssueList'
import { LiveRegion } from '@/components/LiveRegion'
import { NewScanButton } from '@/components/NewScanDialog'
import { AppAddress, isClosed } from '@/components/AppAddress'
import { PageHeader } from '@/components/PageHeader'
import { Pager } from '@/components/Pager'
import { QueryError } from '@/components/QueryError'
import { RepoNotLinked } from '@/components/RepoLink'
import { ScanRow } from '@/components/ScanRow'
import { daysFraction } from '@/components/ScoreTile'
import { ListSkeleton, StripSkeleton } from '@/components/skeletons'
import { AreaStatCell, StatCell, StatStrip } from '@/components/StatStrip'
import { StatusBadge } from '@/components/StatusBadge'
import { Button } from '@/components/ui/button'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { VisitBlocked } from '@/components/VisitBlocked'
import { Ago } from '@/components/Ago'
import { LIST_ROWS, usePageSize } from '@/lib/pageSize'
import { severityTip, tileTip } from '@/lib/tileTips'
import { ago } from '@/lib/utils'
import { MutedNote } from './AlertsMuteBlock'
import { useAppContext } from './AppLayout'
import { AppTimeline } from './AppTimeline'
import { TrendsSection } from './TrendsSection'
import { isLiveStatus } from '@/lib/scanStatus'
import { UptimeDaysCard } from '@/components/UptimeDaysCard'

const ISSUES_PAGE = LIST_ROWS.overviewIssues

export default function OverviewPage() {
  const app = useAppContext()
  const [page, setPage] = useState(0)
  const pageSize = usePageSize(ISSUES_PAGE)
  const issues = useIssues({ app_id: app.id, limit: pageSize, offset: page * pageSize })
  const issueTotal = issues.data?.total
  const scans = useScans(app.id)
  const summary = useAppSummary(app.id)
  const [upDays, setUpDays] = useState<UptimeDays>(30)
  const uptime = useUptime(app.id, !!app.url, upDays)
  const sc = summary.data?.scores
  const basis = summary.data?.basis
  const rests = summary.data?.score_basis
  const base = `/apps/${app.id}`
  const ssl = summary.data?.ssl_days_left
  const running = scans.data?.some((s) => isLiveStatus(s.status)) ?? false
  const firstScanRunning = running && !app.last_scan_at
  const neverScanned = scans.data?.length === 0
  const o = app.open_issues
  const refresh = useRefreshAll()
  const wasRunning = useRef(false)

  // When a scan finishes, reload the app's counts and issues.
  useEffect(() => {
    if (wasRunning.current && !running) refresh()
    wasRunning.current = running
  })

  // Fixing or ignoring issues can shrink the list under the page shown: step back to the last page.
  useEffect(() => {
    if (issueTotal !== undefined && page > 0 && page * pageSize >= issueTotal)
      setPage(Math.max(0, Math.ceil(issueTotal / pageSize) - 1))
  }, [issueTotal, page, pageSize])

  const runningScan = scans.data?.find((s) => s.status === 'queued' || s.status === 'running')

  return (
    <div className="max-w-5xl space-y-6">
      <LiveRegion
        text={
          runningScan
            ? `Report ${runningScan.status}. ${runningScan.progress || 'Waiting for the worker.'}`
            : ''
        }
      />
      <PageHeader
        title={app.name}
        subtitle={
          <span className="flex items-center gap-3">
            <AppAddress app={app} />
            <StatusBadge status={app.status} />
            <span>
              <Ago iso={app.last_scan_at} prefix="Last report " />
            </span>
            {!app.repo && <RepoNotLinked appId={app.id} />}
            <MutedNote app={app} />
          </span>
        }
        actions={<NewScanButton appId={app.id} disabled={running || isClosed(app)} />}
      />

      {neverScanned ? (
        <EmptyState
          icon={Radar}
          title="No reports yet"
          text={
            app.url
              ? 'Pick what to check in the first report. Uptime monitoring already runs on its own.'
              : 'Run the first code scan with New report.'
          }
          action={
            <NewScanButton
              appId={app.id}
              label="Run first report"
              disabled={app.status !== 'active'}
            />
          }
        />
      ) : firstScanRunning ? (
        <EmptyState
          icon={Radar}
          title="First report running"
          text={
            scans.data?.find((s) => s.status === 'running')?.progress ||
            'Waiting for the worker to pick it up.'
          }
          action={
            runningScan && (
              <Button asChild variant="secondary">
                <Link to={`/reports/${runningScan.id}`}>Open report</Link>
              </Button>
            )
          }
        />
      ) : (
        <>
          <VisitBlocked
            block={summary.data?.visit_block}
            shown="Scores and open issues are"
            className="mb-4"
          />
          {summary.isLoading ? (
            <StripSkeleton />
          ) : summary.isError && !summary.data ? (
            <QueryError query={summary} what="the scores" />
          ) : (
            <div className="flex gap-4">
              <StatStrip className="flex-[6]">
                <AreaStatCell
                  label="Security"
                  score={sc?.security}
                  rests={rests?.security}
                  to={`${base}/security`}
                  tip={tileTip('security', basis?.security)}
                />
                <AreaStatCell
                  label="Speed"
                  score={sc?.speed}
                  rests={rests?.speed}
                  to={`${base}/speed`}
                  tip={tileTip('speed', basis?.speed)}
                />
                <AreaStatCell
                  label="Uptime"
                  score={sc?.uptime}
                  to={`${base}/uptime`}
                  tip={tileTip('uptime', undefined, app.uptime_minutes)}
                />
                <AreaStatCell
                  label="Email"
                  score={sc?.email}
                  rests={rests?.email}
                  to={`${base}/email`}
                  tip={tileTip('email', basis?.email)}
                />
                <AreaStatCell
                  label="Exposure"
                  score={sc?.re_exposure}
                  rests={rests?.re_exposure}
                  to={`${base}/exposure`}
                  tip={tileTip('re_exposure', basis?.re_exposure)}
                />
                <StatCell
                  to={`${base}/uptime#certificate`}
                  tip={tileTip('ssl', basis?.ssl)}
                  label="SSL certificate"
                  value={ssl === null || ssl === undefined ? null : Math.max(ssl, 0)}
                  note="days left"
                  meter={ssl === null || ssl === undefined ? null : daysFraction(ssl)}
                  severity={
                    ssl === null || ssl === undefined
                      ? null
                      : ssl < 7
                        ? 'critical'
                        : ssl < 30
                          ? 'medium'
                          : 'ok'
                  }
                />
              </StatStrip>
              <StatStrip className="flex-[3]">
                {(['critical', 'medium', 'info'] as const).map((sev) => (
                  <StatCell
                    key={sev}
                    label={sev[0].toUpperCase() + sev.slice(1)}
                    value={o[sev]}
                    severity={o[sev] === 0 ? 'ok' : sev}
                    srText={o[sev] === 1 ? 'open issue' : 'open issues'}
                    to={`/issues?app=${app.id}&severity=${sev}&from=app`}
                    tip={severityTip(o[sev], sev)}
                  />
                ))}
              </StatStrip>
            </div>
          )}

          {uptime.data?.available && uptime.data.known && (uptime.data.days?.length ?? 0) > 0 && (
            <UptimeDaysCard
              up={uptime.data}
              to={`${base}/uptime`}
              days={upDays}
              onDays={setUpDays}
            />
          )}

          <section>
            <h2 className="mb-3 text-heading">Open issues</h2>
            <IssueList
              items={issues.data?.items}
              loading={issues.isLoading}
              query={issues}
              emptyText={`Last report ${ago(app.last_scan_at)}. New problems show up here.`}
              footer={
                <Pager
                  page={page}
                  size={pageSize}
                  rows={ISSUES_PAGE}
                  total={issues.data?.total ?? 0}
                  onPage={setPage}
                  noun="open issues"
                />
              }
            />
          </section>

          <AppTimeline appId={app.id} />
          <TrendsSection appId={app.id} />
        </>
      )}

      <section>
        <Card>
          <CardHeader>
            <CardTitle>Recent reports</CardTitle>
            <Link to={`/apps/${app.id}/reports`} className="text-xs">
              All reports
            </Link>
          </CardHeader>
          {scans.isLoading && <ListSkeleton rows={3} />}
          <QueryError query={scans} what="the reports" bare />
          {scans.data?.length === 0 && <p className="p-5 text-sm text-muted">No reports yet.</p>}
          {scans.data?.slice(0, 8).map((s) => (
            <ScanRow key={s.id} scan={s} showApp={false} />
          ))}
        </Card>
      </section>
    </div>
  )
}
