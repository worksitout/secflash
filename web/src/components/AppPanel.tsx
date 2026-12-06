// AppPanel: what an app row shows once it is opened, on Home and on Apps alike: address and status,
// then small flat groups (thin line, no card): the five scores (security, speed, uptime, email,
// exposure; "No data yet" when empty, each with what it rests on, or "Couldn't check" with the
// reason on hover), open issues by severity and the last report, and for an app with a website the
// 30-day uptime strip, up or down, and SSL days left. Open app and New report close it. Each score
// has a thin meter under its number. UptimeDot and uptimeWord are the row's own uptime mark,
// shared with AppAccordion.
// Uses: AppAddress, Ago, hooks.useScans, AppSummary (from /api/home), NewScanButton, ScoreBasis,
// ScoreTile (scoreSeverity, ScoreMeter), SeverityBadge, StatusBadge, UptimeStrip, lib/uptime,
// lib/scanFilters.
// Used by: AppAccordion.
import { FileText } from 'lucide-react'
import { Link } from 'react-router'
import { useScans } from '@/api/hooks'
import type { App, AppSummary, ScoreBasisInfo, ScoreKey, Scores } from '@/api/types'
import { Ago } from '@/components/Ago'
import { AppAddress, isClosed, isRepoOnly } from '@/components/AppAddress'
import { NewScanButton } from '@/components/NewScanDialog'
import { basisCount } from '@/components/ScoreBasis'
import { ScoreMeter, scoreSeverity } from '@/components/ScoreTile'
import { SeverityDot } from '@/components/SeverityBadge'
import { StatusBadge } from '@/components/StatusBadge'
import { Button } from '@/components/ui/button'
import { UptimeStrip } from '@/components/UptimeStrip'
import { reportKindLabel } from '@/lib/scanFilters'
import { formatUptime } from '@/lib/uptime'
import { cn } from '@/lib/utils'

type Uptime = AppSummary['uptime'] | undefined

const AREAS: [keyof Scores, string][] = [
  ['security', 'Security'],
  ['speed', 'Speed'],
  ['uptime', 'Uptime'],
  ['email', 'Email'],
  ['re_exposure', 'Exposure'],
]

export function UptimeDot({ up }: { up: Uptime }) {
  const healthy = up?.healthy
  return (
    <span
      aria-hidden
      className={cn(
        'inline-block size-2 shrink-0 rounded-full',
        healthy === true ? 'bg-ok' : healthy === false ? 'bg-critical' : 'bg-muted',
      )}
    />
  )
}

export function uptimeWord(up: Uptime): string {
  if (!up || up.healthy === null || up.healthy === undefined) return 'Uptime unknown'
  return up.healthy ? 'Up' : 'Down'
}

/** A small flat group in the open row: a thin line around a label and its few facts, not a card. */
function Group({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div
      role="group"
      aria-label={label}
      className="min-w-0 space-y-1.5 rounded-md border border-line px-3 py-2.5"
    >
      <div className="text-xs text-muted">{label}</div>
      {children}
    </div>
  )
}

function MiniScore({
  label,
  score,
  rests,
}: {
  label: string
  score: number | null | undefined
  /** What the score rests on: "6 of 9 checks" under it, or why there is none. */
  rests?: ScoreBasisInfo
}) {
  const has = score !== null && score !== undefined
  const why = !has ? rests?.no_score : undefined
  return (
    <div className="min-w-0" title={why}>
      <div className="truncate text-xs text-muted">{label}</div>
      <div
        className={cn(
          'flex h-8 items-center',
          has ? 'font-heading text-2xl font-extrabold' : 'text-sm text-muted',
        )}
      >
        {has ? score : why ? 'Couldn’t check' : 'No data yet'}
      </div>
      <ScoreMeter
        fraction={has ? score / 100 : null}
        severity={has ? scoreSeverity(score) : null}
        className="mt-1"
      />
      {has && rests?.of ? (
        <div className="mt-1 truncate text-xs text-muted">
          {basisCount({ ran: rests.ran ?? 0, of: rests.of })}
        </div>
      ) : null}
    </div>
  )
}

export function AppPanel({
  id,
  app,
  summary,
  ready,
}: {
  id: string
  app: App
  /** From /api/home; missing while it loads, and for an app it leaves out (an archived one). */
  summary: AppSummary | undefined
  /** Whether /api/home has answered. */
  ready: boolean
}) {
  const o = app.open_issues
  const total = o.critical + o.medium + o.info
  const up = summary?.uptime
  const ssl = summary?.ssl_days_left
  const scores = summary?.scores
  return (
    <div id={id} role="region" aria-label={app.name} className="space-y-4 pt-2 pr-5 pb-5 pl-5">
      <div className="flex items-center gap-3">
        <AppAddress app={app} className="min-w-0" />
        <StatusBadge status={app.status} />
      </div>
      <div className="space-y-2">
        <Group label="Scores">
          {scores ? (
            <div className="grid grid-cols-5 gap-4">
              {AREAS.map(([key, label]) => (
                <MiniScore
                  key={key}
                  label={label}
                  score={scores[key]}
                  rests={summary?.score_basis?.[key as ScoreKey]}
                />
              ))}
            </div>
          ) : (
            <div className="text-sm text-muted">
              {summary || ready ? 'No data yet' : 'Loading...'}
            </div>
          )}
        </Group>
        <div className="grid grid-cols-2 gap-2">
          <Group label="Open issues">
            {total === 0 ? (
              <span className="inline-flex items-center gap-1.5 text-sm text-muted">
                <SeverityDot severity="ok" /> No open issues
              </span>
            ) : (
              <div className="flex items-center gap-4 text-sm">
                {(['critical', 'medium', 'info'] as const).map((k) => (
                  <span key={k} className="inline-flex items-center gap-1.5">
                    <SeverityDot severity={k} />
                    <span className="font-medium">{o[k]}</span>
                    <span className="text-xs text-muted capitalize">{k}</span>
                  </span>
                ))}
              </div>
            )}
            {total > 0 && (
              <Link to={`/issues?app=${app.id}`} className="text-xs">
                See the issues
              </Link>
            )}
          </Group>
          <Group label="Last report">
            <LastScan app={app} />
          </Group>
        </div>
        {!isRepoOnly(app) && (
          <div className="grid grid-cols-[calc(50%-0.25rem)_minmax(0,1fr)_minmax(0,1fr)] gap-2">
            <Group label="Uptime, last 30 days">
              {up && up.days.length > 0 ? (
                <UptimeStrip days={up.days} barClassName="h-5" />
              ) : (
                <div className="text-xs text-muted">
                  {!summary
                    ? ready
                      ? 'No data yet'
                      : 'Loading...'
                    : up?.available
                      ? 'Not monitored yet'
                      : 'Uptime monitor not running'}
                </div>
              )}
            </Group>
            <Group label="Status">
              <div className="flex items-center gap-2 text-sm">
                <UptimeDot up={up} />
                {uptimeWord(up)}
                {up?.uptime_30d !== null && up?.uptime_30d !== undefined && (
                  <span className="text-muted">· {formatUptime(up.uptime_30d)}</span>
                )}
              </div>
            </Group>
            <Group label="SSL">
              <div className="flex items-center gap-1.5 text-sm">
                {ssl === null || ssl === undefined ? (
                  <span className="text-muted">No data yet</span>
                ) : (
                  <>
                    <SeverityDot severity={ssl < 7 ? 'critical' : ssl < 30 ? 'medium' : 'ok'} />
                    {Math.max(ssl, 0)} days left
                  </>
                )}
              </div>
            </Group>
          </div>
        )}
      </div>
      <div className="flex items-center gap-2">
        <Button asChild variant="secondary">
          <Link to={`/apps/${app.id}/overview`}>Open app</Link>
        </Button>
        <NewScanButton appId={app.id} disabled={isClosed(app)} />
      </div>
    </div>
  )
}

function LastScan({ app }: { app: App }) {
  const scans = useScans(app.id, 1)
  const s = scans.data?.[0]
  if (scans.isLoading) return <div className="text-sm text-muted">Loading...</div>
  if (!s) return <div className="text-sm text-muted">No report yet</div>
  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-2 text-sm">
        <StatusBadge status={s.status} />
        <span>{reportKindLabel(s.kind)}</span>
        <span className="text-xs text-muted">
          <Ago iso={s.finished_at ?? s.created_at} />
        </span>
      </div>
      <Link to={`/reports/${s.id}`} className="inline-flex items-center gap-1 text-xs">
        <FileText className="size-3.5" aria-hidden /> View report
      </Link>
    </div>
  )
}
