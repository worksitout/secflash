// SchedulesPage (/monitoring/schedules): when each thing is checked, in three tabs. Checks: machine
// health, threat matching, the commit check and each hosting account, with a picker, then the
// attack-style checks as manual only, with no picker. Uptime: one picker per app
// and server, inside what Gatus allows. Reports and audits: read-only rows linking to where they're
// set, plus the weekly digest (while lib/digest's WEEKLY_DIGEST_ON is on) and the alert
// follow-ups (the timed test alert, the repeat of an unopened critical alert, the reminder for an
// open issue). The options and limits come from the API, which enforces them too.
// An admin picks and it saves at once; a member reads. Off says plainly that nothing will look.
// A timer is one line (name, how often, next run, the picker); its description sits behind an "i"
// (InfoTip), and a note that is true now ("Not connected.") stays under the line.
// Uses: hooks-schedules, AdminOnly, EmptyState, InfoTip, QueryError, skeletons, ui/card, ui/input (Select),
// lib/schedules, lib/digest, MonitoringFrame, useMonitorView. Used by: src/App.tsx routes.
import { Activity } from 'lucide-react'
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { useSaveSchedule, useSaveUptime, useSchedules } from '@/api/hooks-schedules'
import type { ScheduleBoard, ScheduleCheck, ScheduleUptime } from '@/api/types'
import { AdminOnlyNote, useIsAdmin } from '@/components/AdminOnly'
import { EmptyState, StateNote } from '@/components/EmptyState'
import { InfoTip } from '@/components/InfoTip'
import { QueryError } from '@/components/QueryError'
import { ListSkeleton } from '@/components/skeletons'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { Select } from '@/components/ui/select'
import { WEEKLY_DIGEST_ON } from '@/lib/digest'
import { everyLabel, nextText, soonText } from '@/lib/schedules'
import { errorText } from '@/lib/utils'
import { MonitoringFrame } from './MonitoringLayout'
import { useMonitorView } from './useMonitorView'

const COLUMNS = 'grid grid-cols-[minmax(0,1fr)_11rem_9rem_14.5rem] items-center gap-4'

/** A card of timers. `timed` adds the column names once, so a row needs no labels of its own. */
function Section({
  title,
  timed = true,
  children,
}: {
  title: string
  timed?: boolean
  children: ReactNode
}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      {timed && (
        <div
          aria-hidden
          className={`${COLUMNS} border-b border-line px-5 py-2 text-meta text-muted`}
        >
          <span>Name</span>
          <span>Runs</span>
          <span>Next run</span>
          <span />
        </div>
      )}
      <div className="divide-y divide-line">{children}</div>
    </Card>
  )
}

/** One timed thing on one line: name, how often, next run, then `end` (its picker, a link, or the
 *  words "Manual only"). `about` is the description behind the "i"; `fact` stays next to the name
 *  (an address); `notes` say something that is true now and stay visible under the line. */
function Row({
  testId,
  name,
  title,
  about,
  fact,
  every,
  next,
  end,
  notes,
}: {
  testId: string
  /** The plain name, for the "i" button's label. */
  name: string
  /** The name as shown, when it is a link. */
  title?: ReactNode
  about?: ReactNode
  fact?: ReactNode
  every?: string
  next?: string
  end: ReactNode
  notes?: ReactNode
}) {
  return (
    <div data-testid={testId} className="px-5 py-2.5">
      <div className={`${COLUMNS} min-h-9`}>
        <div className="flex min-w-0 items-center gap-1.5">
          <span className="truncate text-body font-medium">{title ?? name}</span>
          {about && <InfoTip label={name}>{about}</InfoTip>}
          {fact && <span className="ml-2 min-w-0 truncate text-table text-muted">{fact}</span>}
        </div>
        <span className="text-body">
          <span className="sr-only">Runs </span>
          {every === undefined ? '' : everyLabel(every)}
        </span>
        <span className={next ? 'text-body' : 'text-body text-muted'}>
          <span className="sr-only">Next run </span>
          {next || 'Not planned'}
        </span>
        <div className="flex justify-end text-body">{end}</div>
      </div>
      {notes && <div className="mt-1.5 mb-1 space-y-1">{notes}</div>}
    </div>
  )
}

type Choice = { minutes: number; label: string }

function Picker({
  label,
  value,
  defaultValue,
  options,
  busy,
  onPick,
}: {
  label: string
  value: number
  defaultValue: number
  options: Choice[]
  busy: boolean
  onPick: (minutes: number) => void
}) {
  return (
    <Select
      aria-label={`How often: ${label}`}
      value={value}
      disabled={busy}
      onValueChange={(v) => onPick(Number(v))}
    >
      {options.map((o) => (
        <option key={o.minutes} value={o.minutes}>
          {everyLabel(o.label)}
          {o.minutes === defaultValue ? ' (default)' : ''}
        </option>
      ))}
    </Select>
  )
}

function CheckRow({ c }: { c: ScheduleCheck }) {
  const admin = useIsAdmin()
  const save = useSaveSchedule()
  const off = c.minutes === 0
  return (
    <Row
      testId={`timer-${c.key}`}
      name={c.label}
      about={c.what}
      every={c.every}
      next={off ? '' : nextText(c.next_at)}
      end={
        admin ? (
          <Picker
            label={c.label}
            value={c.minutes}
            defaultValue={c.default_minutes}
            options={c.options}
            busy={save.isPending}
            onPick={(minutes) =>
              save.mutate(
                { key: c.key, minutes },
                { onError: (err) => toast.error(errorText(err)) },
              )
            }
          />
        ) : null
      }
      notes={
        <>
          {off && <StateNote tone="attention">{c.off_note}</StateNote>}
          {!off && c.note && <StateNote tone="neutral">{c.note}</StateNote>}
        </>
      }
    />
  )
}

function ChecksTab({ board }: { board: ScheduleBoard }) {
  const group = (name: string) => board.checks.filter((c) => c.group === name)
  return (
    <>
      <Section title="On this install">
        {group('checks').map((c) => (
          <CheckRow key={c.key} c={c} />
        ))}
      </Section>
      <Section title="Hosting accounts">
        {group('hosting').map((c) => (
          <CheckRow key={c.key} c={c} />
        ))}
      </Section>
      <Section title="Attack-style checks" timed={false}>
        {board.manual.map((m) => (
          <div
            key={m.kind}
            data-testid={`manual-${m.kind}`}
            className="flex min-h-14 items-center gap-1.5 px-5 py-2.5"
          >
            <span className="text-body font-medium">{m.label}</span>
            <InfoTip label={m.label}>{m.why}</InfoTip>
            <span className="ml-auto shrink-0 text-body text-muted">Manual only</span>
          </div>
        ))}
      </Section>
    </>
  )
}

function UptimeRow({ u }: { u: ScheduleUptime }) {
  const admin = useIsAdmin()
  const save = useSaveUptime()
  return (
    <Row
      testId={`uptime-${u.kind}-${u.id}`}
      name={u.name}
      title={<Link to={u.href}>{u.name}</Link>}
      fact={<span className="font-mono">{u.host}</span>}
      every={u.every}
      next={soonText(u.minutes)}
      end={
        admin ? (
          <Picker
            label={u.name}
            value={u.minutes}
            defaultValue={u.default_minutes}
            options={u.options}
            busy={save.isPending}
            onPick={(minutes) =>
              save.mutate(
                { kind: u.kind, id: u.id, minutes },
                { onError: (err) => toast.error(errorText(err)) },
              )
            }
          />
        ) : null
      }
      notes={u.note && <StateNote tone="attention">{u.note}</StateNote>}
    />
  )
}

function UptimeTab({ board }: { board: ScheduleBoard }) {
  if (!board.uptime.length)
    return (
      <EmptyState
        icon={Activity}
        title="Nothing to watch yet"
        text="Add an app, or a server other than this box, and it shows up here."
      />
    )
  return (
    <>
      <StateNote tone="info">
        Something counts as down after 3 failed checks in a row, so a slower check means a later
        alert. To stop watching an app, pause it in its settings.
      </StateNote>
      <Section title="Apps and servers">
        {board.uptime.map((u) => (
          <UptimeRow key={`${u.kind}-${u.id}`} u={u} />
        ))}
      </Section>
    </>
  )
}

function ReportsTab({ board }: { board: ScheduleBoard }) {
  const { digest, reports, follow_ups } = board
  const rows = (kind: string) => reports.filter((r) => r.kind === kind)
  const list = (kind: string) =>
    rows(kind).map((r) => (
      <Row
        key={`${kind}-${r.id}`}
        testId={`report-${kind}-${r.id}`}
        name={r.name}
        fact={r.note}
        every={r.every}
        next={nextText(r.next_at)}
        end={<Link to={r.href}>Change</Link>}
      />
    ))
  return (
    <>
      {rows('app').length > 0 && <Section title="Reports per app">{list('app')}</Section>}
      {rows('server').length > 0 && <Section title="Audits per server">{list('server')}</Section>}
      {WEEKLY_DIGEST_ON && (
        <Section title="Summaries">
          <Row
            testId="digest"
            name="Weekly digest"
            about="One summary a week instead of many alerts."
            every={digest.every}
            next={nextText(digest.next_at)}
            end={<Link to={digest.href}>Change the digest</Link>}
          />
        </Section>
      )}
      <Section title="Alert follow-ups">
        {follow_ups.map((f) => (
          <Row
            key={f.key}
            testId={`follow-up-${f.key}`}
            name={f.name}
            every={f.every}
            next={f.next_at ? nextText(f.next_at) : ''}
            end={<Link to={f.href}>Change</Link>}
          />
        ))}
      </Section>
    </>
  )
}

const TABS = { checks: ChecksTab, uptime: UptimeTab, reports: ReportsTab }

export function SchedulesPage() {
  const view = useMonitorView('schedules')
  const admin = useIsAdmin()
  const board = useSchedules()
  const Tab = TABS[view.tab as keyof typeof TABS] ?? ChecksTab
  return (
    <MonitoringFrame view={view} rows={[]}>
      {board.isLoading ? (
        <ListSkeleton rows={4} />
      ) : !board.data ? (
        <QueryError query={board} what="schedules" />
      ) : (
        <>
          {!admin && (
            <AdminOnlyNote>Everyone can read these timings; an admin sets them.</AdminOnlyNote>
          )}
          <Tab board={board.data} />
          <p className="text-meta">
            <Link to="/settings/notifications" className="text-muted hover:text-fg">
              Alert quiet hours
            </Link>
          </p>
        </>
      )}
    </MonitoringFrame>
  )
}

export default SchedulesPage
