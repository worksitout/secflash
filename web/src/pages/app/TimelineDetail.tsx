// The list under the app timeline: what happened in the 24 hours after the picked deploy (changes,
// issues, downtime, the score before and after), or what a picked day's line stands for (its
// deploys and pushes, issues opened and fixed, or changes). Every row opens the thing itself.
// Uses: react-router, SeverityBadge (dot), lib/utils (dateTime), timelineData.
// Used by: AppTimeline, TimelineChart (the paths and words).
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { SeverityDot } from '@/components/SeverityBadge'
import { cn, dateTime } from '@/lib/utils'
import {
  aftermath,
  type ChangeMark,
  type DeployMark,
  dayWords,
  type IssueMark,
  lasted,
  type Outage,
} from './timelineData'
import type { Timeline } from '@/api/hooks-timeline'

export const reportPath = (scanId: number) => `/reports/${scanId}`
export const issuePath = (findingId: number) => `/issues/${findingId}`
export const changesPath = (appId: number) => `/monitoring/changes?tab=app&app=${appId}`
export const uptimePath = (appId: number) => `/apps/${appId}/uptime`

export const deployWords = (d: DeployMark) => (d.kind === 'push' ? 'Push' : 'Deploy')
export const issueWords = (i: IssueMark) =>
  `${i.kind === 'fixed' ? 'Fixed' : 'Issue opened'}: ${i.title}`
export const changeWords = (c: ChangeMark) => `Change seen: ${c.title}`
export const outageWords = (o: Outage) =>
  o.ongoing ? `Down for ${lasted(o)}, still down` : `Down for ${lasted(o)}`

/** What a picked line stands for. */
export type Picked =
  | { type: 'deploy'; deploy: DeployMark }
  | { type: 'deploys'; items: DeployMark[] }
  | { type: 'changes'; items: ChangeMark[] }
  | { type: 'issues'; items: IssueMark[] }

/** A deploy's short upright line, as on the chart: solid for a deploy, dashed for a push. */
function DeployMarker({ kind }: { kind: string }) {
  return (
    <span className={cn('block h-3.5 border-l-2 border-fg', kind === 'push' && 'border-dashed')} />
  )
}

function Row({
  marker,
  to,
  at,
  children,
}: {
  marker: ReactNode
  to: string
  at: string
  children: ReactNode
}) {
  return (
    <li>
      <Link
        to={to}
        className="flex items-center gap-3 rounded-md px-2 py-1.5 text-sm text-fg no-underline hover:bg-active-hover"
      >
        <span className="flex w-4 shrink-0 justify-center">{marker}</span>
        <span className="min-w-0 flex-1 truncate">{children}</span>
        <time dateTime={at} className="shrink-0 font-mono text-xs text-muted">
          {dateTime(at)}
        </time>
      </Link>
    </li>
  )
}

const changeRow = (c: ChangeMark, appId: number) => (
  <Row
    key={`c${c.id}`}
    marker={<SeverityDot severity={c.severity} />}
    to={changesPath(appId)}
    at={c.at}
  >
    {changeWords(c)}
  </Row>
)

const issueRow = (i: IssueMark) => (
  <Row
    key={`i${i.finding_id}${i.kind}${i.at}`}
    marker={<SeverityDot severity={i.kind === 'fixed' ? 'ok' : i.severity} />}
    to={issuePath(i.finding_id)}
    at={i.at}
  >
    {issueWords(i)}
  </Row>
)

const deployRow = (d: DeployMark) => (
  <Row
    key={`d${d.scan_id}`}
    marker={<DeployMarker kind={d.kind} />}
    to={reportPath(d.scan_id)}
    at={d.at}
  >
    {deployWords(d)}: open its report
  </Row>
)

function AfterDeploy({
  deploy,
  timeline,
  appId,
}: {
  deploy: DeployMark
  timeline: Timeline
  appId: number
}) {
  const after = aftermath(deploy, timeline)
  const quiet =
    after.changes.length + after.issues.length + after.outages.length === 0 && !after.score
  return (
    <>
      <h3 className="px-2 text-sm font-medium">
        In the 24 hours after the {deployWords(deploy).toLowerCase()} on {dateTime(deploy.at)}
      </h3>
      <ul className="mt-2 grid gap-0.5">
        {deployRow(deploy)}
        {after.changes.map((c) => changeRow(c, appId))}
        {after.issues.map(issueRow)}
        {after.outages.map((o) => (
          <Row
            key={`o${o.start}`}
            marker={<SeverityDot severity="critical" />}
            to={uptimePath(appId)}
            at={o.start}
          >
            {outageWords(o)}
          </Row>
        ))}
      </ul>
      {after.score && after.score.before !== after.score.after && (
        <p className="mt-2 px-2 text-sm">
          Score <span className="font-mono">{after.score.before}</span> to{' '}
          <span className="font-mono">{after.score.after}</span>
        </p>
      )}
      {quiet && (
        <p className="mt-2 px-2 text-sm text-muted">Nothing changed, no new issues, no downtime.</p>
      )}
    </>
  )
}

const HEADING = {
  deploys: 'Deploys and pushes',
  issues: 'Issues opened and fixed',
  changes: 'Changes seen',
} as const

export function TimelineDetail({
  picked,
  timeline,
  appId,
}: {
  picked: Picked
  timeline: Timeline
  appId: number
}) {
  if (picked.type === 'deploy')
    return (
      <div aria-live="polite" className="border-t border-line px-3 py-4">
        <AfterDeploy deploy={picked.deploy} timeline={timeline} appId={appId} />
      </div>
    )
  const heading = `${HEADING[picked.type]} on ${dayWords(picked.items[0].at)}`
  return (
    <div aria-live="polite" className="border-t border-line px-3 py-4">
      <h3 className="px-2 text-sm font-medium">{heading}</h3>
      <ul aria-label={heading} className="mt-2 grid gap-0.5">
        {picked.type === 'deploys' && picked.items.map(deployRow)}
        {picked.type === 'changes' && picked.items.map((c) => changeRow(c, appId))}
        {picked.type === 'issues' && picked.items.map(issueRow)}
      </ul>
    </div>
  )
}
