// The calm top of the report: breadcrumb (ReportCrumbs, also on the live and the empty report),
// title, then one quiet line with the app's domain (whereOf: a repo-only app's repo) and the date, and the Compare (a finished
// report only: a menu of the app's other finished reports, report/ComparePicker) and the page's
// actions (the PDF is in Export). A code scan a commit started says that the other groups weren't
// part of the run and links the newest report that had them. Duration, check count, report id and who started it live in the What ran section.
// Below it, the host-block note when the host's firewall blocked SecFlash (vendor, when, which
// check, a link to the docs on letting SecFlash through).
// Extra header buttons (Run details, Export) come from the page through lib/reportActions.
// Uses: lucide-react, react-router, ui/button, report/ComparePicker, report/util, src/api/report,
// lib/reportActions. Used by: pages/reports/ReportPage, report/CompactReport, report/RunProgress.
import { Calendar, GitBranch, Globe, ShieldAlert } from 'lucide-react'
import { Link } from 'react-router'
import type { HostBlockInfo, ReportData } from '@/api/report'
import { Button } from '@/components/ui/button'
import { useReportActions } from '@/lib/reportActions'
import { ComparePicker } from './ComparePicker'
import { longDate } from './util'
import { StripCrumbs } from '@/components/TopStrip'

/** "<App> › Reports › Report #12": the app, its reports, this one. */
export function ReportCrumbs({ r }: { r: ReportData }) {
  return (
    <StripCrumbs
      items={[
        { label: r.app.name, to: `/apps/${r.app.id}/overview` },
        { label: 'Reports', to: `/apps/${r.app.id}/reports` },
        { label: `Report #${r.scan.id}` },
      ]}
    />
  )
}

/** The app's address without the scheme or a trailing slash. */
export const hostOf = (url: string) => url.replace(/^https?:\/\//, '').replace(/\/$/, '')

/** Where the report's app lives: its address without the scheme, or a repo-only app's repo. */
export const whereOf = (app: { url: string | null; repo?: string | null }) =>
  app.url ? hostOf(app.url) : (app.repo ?? '')

export function ReportHead({ r, title }: { r: ReportData; title: string }) {
  const host = whereOf(r.app)
  const actions = useReportActions()
  return (
    <>
      <ReportCrumbs r={r} />
      <header className="mb-5 flex items-start gap-6">
        <div>
          <h1 className="text-[1.75rem] leading-tight">{title}</h1>
          <div className="mt-2 flex flex-wrap gap-x-3.5 gap-y-1 text-[0.8125rem] text-muted">
            <span className="inline-flex items-center gap-1.5">
              {r.app.url ? (
                <Globe className="size-3.5" aria-hidden />
              ) : (
                <GitBranch className="size-3.5" aria-hidden />
              )}
              {host}
            </span>
            <span className="inline-flex items-center gap-1.5">
              <Calendar className="size-3.5" aria-hidden />
              {longDate(r.report.started_at ?? r.scan.created_at)}
            </span>
          </div>
          {r.report.commit_code_scan && (
            <p className="mt-2 text-[0.8125rem] text-muted">
              A new commit started this report, so it ran only the code scan. The other groups
              weren’t part of this run.
              {r.report.other_groups && (
                <>
                  {' '}
                  <Link to={`/reports/${r.report.other_groups.id}`}>
                    Open the newest report that had them
                  </Link>
                </>
              )}
            </p>
          )}
          {!r.is_latest && (
            <p className="mt-2 text-[0.8125rem] text-muted">
              A newer report of this app exists. Open issues below are as they are now.
            </p>
          )}
        </div>
        <div className="ml-auto flex shrink-0 gap-2" data-no-print>
          {r.scan.status === 'done' && (
            <ComparePicker
              appId={r.app.id}
              scanId={r.scan.id}
              previousId={r.previous?.id ?? null}
            />
          )}
          {actions}
        </div>
      </header>
      {r.host_block && <HostBlock hb={r.host_block} />}
    </>
  )
}

function HostBlock({ hb }: { hb: HostBlockInfo }) {
  const who = hb.vendor ? `${hb.vendor}’s firewall` : 'The site’s firewall'
  const at = hb.at
    ? ` at ${new Date(hb.at).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}`
    : ''
  const last = hb.check === 'load_test'
  return (
    <div
      role="note"
      className="mb-4 flex items-start gap-3 rounded-md border border-line bg-raised px-3.5 py-3 text-[0.8438rem]"
    >
      <ShieldAlert className="mt-0.5 size-4 shrink-0 text-medium" aria-hidden />
      <div className="flex-1">
        <b className="font-semibold">
          {who} blocked SecFlash{at}
        </b>
        , during the {hb.check_label.split(' (')[0].toLowerCase()} (
        <span className="font-mono text-xs">{hb.evidence}</span>).{' '}
        {last
          ? 'The load test stopped. It ran last, so the other checks were not affected.'
          : 'Checks that ran after the block may have seen the block page, so their results may be unreliable.'}
      </div>
      <Button size="sm" variant="secondary" asChild data-no-print>
        <Link to={hb.docs}>How to let SecFlash through</Link>
      </Button>
    </div>
  )
}
