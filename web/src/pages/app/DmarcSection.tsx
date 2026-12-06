// DmarcSection: the DMARC reports part of the Email and domain page. The mailbox line (server,
// folder, when it was last read, how many reports from how many mail providers, a link to its
// settings), the time range, the figures (messages, passed and failed DMARC, sending services,
// unknown senders), messages per day (passed and failed), who sends mail as the domain
// (DmarcSenders) and the open DMARC report issues. With no mailbox and no reports it is one line
// with the settings link.
// Uses: hooks-dmarc, hooks (useIssues), StatStrip, ui/chip-tabs (TimeRangeTabs), monitoring/charts
// (TimeChart), IssueList, IssueSearch (matchesSearch), Ago, QueryError, skeletons, DmarcSenders.
// Used by: EmailPage.
import { useState } from 'react'
import { Link } from 'react-router'
import { useIssues } from '@/api/hooks'
import { DMARC_RANGES, type DmarcData, type DmarcRange, useDmarc } from '@/api/hooks-dmarc'
import { Ago } from '@/components/Ago'
import { IssueList } from '@/components/IssueList'
import { matchesSearch } from '@/components/IssueSearch'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { StatCell, StatStrip } from '@/components/StatStrip'
import { TimeRangeTabs } from '@/components/ui/chip-tabs'
import { TimeChart } from '@/pages/monitoring/charts'
import { DmarcSenders } from './DmarcSenders'

/** check_id prefix of the issues the reports raise (worker.jobs.dmarc.findings). */
export const DMARC_CHECKS = 'email.dmarc_report_'
const SERIES = [
  { key: 'passed', label: 'Passed', color: 'var(--chart-1)' },
  { key: 'failed', label: 'Failed', color: 'var(--chart-2)' },
]
const num = (n: number) => n.toLocaleString('en-GB')
const dayLabel = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString('en-GB', {
    day: 'numeric',
    month: 'short',
    timeZone: 'UTC',
  })

function MailboxLine({ appId, data }: { appId: number; data: DmarcData }) {
  const box = data.mailbox
  const settings = (
    <Link
      to={`/apps/${appId}/settings#dmarc-mailbox`}
      className="text-meta text-muted hover:text-fg"
    >
      Mailbox settings
    </Link>
  )
  if (!box)
    return (
      <p className="flex items-center gap-4 text-body">
        <span className="text-muted">No reports mailbox</span>
        {settings}
      </p>
    )
  return (
    <p className="flex flex-wrap items-center gap-x-4 gap-y-1 text-body">
      <span>
        <span className="text-muted">Mailbox:</span>{' '}
        <span className="font-mono text-xs">{box.host}</span>, folder {box.folder}
      </span>
      <span>
        <span className="text-muted">Read:</span>{' '}
        {box.read_at ? <Ago iso={box.read_at} /> : 'not yet'}
      </span>
      {box.read_status === 'failed' && (
        <span role="alert" className="text-critical">
          {box.read_error || 'The last read failed'}
        </span>
      )}
      <span>
        <span className="text-muted">Reports:</span> {num(data.reports)} from {num(data.providers)}{' '}
        mail provider{data.providers === 1 ? '' : 's'}
      </span>
      {settings}
    </p>
  )
}

function Figures({ data }: { data: DmarcData }) {
  const percent = data.messages ? Math.round((1000 * data.passed) / data.messages) / 10 : null
  return (
    <StatStrip>
      <StatCell label="Messages" value={num(data.messages)} severity={null} />
      <StatCell
        label="Passed DMARC"
        value={percent}
        unit="%"
        severity={percent === null ? null : 'ok'}
      />
      <StatCell
        label="Failed DMARC"
        value={num(data.failed)}
        unit="messages"
        severity={data.failed ? 'medium' : 'ok'}
      />
      <StatCell label="Sending services" value={num(data.known)} severity={null} />
      <StatCell
        label="Unknown senders"
        value={num(data.unknown)}
        severity={data.unknown ? 'medium' : 'ok'}
      />
    </StatStrip>
  )
}

export function DmarcSection({ appId, search = '' }: { appId: number; search?: string }) {
  const [days, setDays] = useState<DmarcRange>(30)
  const query = useDmarc(appId, days)
  const issues = useIssues({ app_id: appId, check: [DMARC_CHECKS] })
  const data = query.data
  const empty = data && !data.mailbox && data.reports_ever === 0
  return (
    <section id="dmarc" aria-labelledby="dmarc-h" className="scroll-mt-6 space-y-3">
      <h2 id="dmarc-h" className="text-heading">
        DMARC reports
      </h2>
      {query.isLoading ? (
        <CardSkeleton lines={4} />
      ) : !data ? (
        <QueryError query={query} what="the DMARC reports" />
      ) : (
        <>
          <MailboxLine appId={appId} data={data} />
          {!empty && (
            <>
              <TimeRangeTabs ranges={DMARC_RANGES} value={days} onChange={setDays} />
              <Figures data={data} />
              <TimeChart
                title="Messages per day"
                noun="messages"
                series={SERIES}
                data={data.daily.map((d) => ({
                  label: dayLabel(d.day),
                  passed: d.passed,
                  failed: d.failed,
                }))}
              />
              {data.senders.length > 0 && <DmarcSenders data={data} />}
              <IssueList
                items={issues.data?.items.filter((i) => matchesSearch(i, search))}
                loading={issues.isLoading}
                query={issues}
                searched={search}
                compact
                emptyText="No open DMARC report issues."
              />
            </>
          )}
        </>
      )}
    </section>
  )
}
