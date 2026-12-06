// Detections (/monitoring/detections): what the host watch saw on the box SecFlash runs on (a new
// SSH key, account, sudo rule, cron job, systemd unit, PAM file, preloaded library or listening
// port; failed login bursts and logins from a new address; a process pinning the CPU, a spike in
// bytes sent, a new outbound connection), newest first, with Mark as expected. It says plainly
// when the watch isn't running, when the last look failed or couldn't read something (this box's
// logins among them), and how often it checks, with a link to change that in Schedules and one to
// the docs page on how Host watch works. What isn't watched yet is listed under it.
// Uses: react-router, hooks-detections, EmptyState, QueryError, skeletons, ui/card, DetectionParts,
// MonitoringLayout (MonitoringFrame), MonitorRows, lib/attackCoverage, lib/detections,
// lib/monitorFilters, lib/monitoringPages, useMonitorView.
// Used by: src/App.tsx routes.
import { Radar } from 'lucide-react'
import { Link } from 'react-router'
import { type WatchState, useDetections } from '@/api/hooks-detections'
import { EmptyState, StateNote } from '@/components/EmptyState'
import { QueryError } from '@/components/QueryError'
import { ListSkeleton } from '@/components/skeletons'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { TRACKED } from '@/lib/attackCoverage'
import {
  detectionRows,
  loginsUnread,
  NOT_WATCHING,
  otherUnread,
  unreadWords,
} from '@/lib/detections'
import { filterRows } from '@/lib/monitorFilters'
import { monitoringPath } from '@/lib/monitoringPages'
import { DETECTION_PARTS } from './DetectionParts'
import { MonitoringFrame } from './MonitoringLayout'
import { MonitorRows } from './MonitorRows'
import { useMonitorView } from './useMonitorView'

const EMPTY: Record<string, string> = {
  new: 'No events or changes on the box in this range.',
  expected: 'Nothing marked as expected in this range.',
}

function WatchNotes({ state }: { state: WatchState }) {
  const stopped = NOT_WATCHING[state.reason]
  if (stopped) {
    return (
      <EmptyState
        icon={Radar}
        title={stopped.title}
        text={stopped.text}
        action={
          state.reason === 'off' && (
            <Link to={monitoringPath('schedules')}>Turn it on in Schedules</Link>
          )
        }
      />
    )
  }
  const logins = loginsUnread(state)
  const unread = otherUnread(state)
  return (
    <>
      {state.reason === 'failed' && (
        <StateNote tone="error">
          The last look failed: {state.error}. Nothing was compared, and that doesn’t count as a
          change.
        </StateNote>
      )}
      {logins && (
        <StateNote tone="attention">
          Can’t read logins on this box: {logins.why}. Nothing is guessed in their place.
        </StateNote>
      )}
      {unread.length > 0 && (
        <StateNote tone="attention">
          The last look couldn’t read {unreadWords(unread)}. Nothing was recorded for it, and it
          doesn’t count as a change.
        </StateNote>
      )}
      <p data-testid="watch-timing" className="flex items-center gap-4 text-body">
        <span>
          <span className="text-muted">Checks:</span> {state.every}
        </span>
        <Link to={monitoringPath('schedules')} className="text-meta text-muted hover:text-fg">
          Change in Schedules
        </Link>
        <Link to="/docs/host-watch" className="text-meta text-muted hover:text-fg">
          How Host watch works
        </Link>
      </p>
    </>
  )
}

function NotWatchedYet() {
  const planned = TRACKED.filter((t) => !t.live)
  return (
    <Card>
      <CardHeader>
        <CardTitle>Not watched yet</CardTitle>
      </CardHeader>
      <CardBody>
        <ul aria-label="Not watched yet" className="space-y-2 text-sm">
          {planned.map((t) => (
            <li key={t.name}>
              <span className="font-medium">{t.name}</span>
              <span className="text-muted">: {t.examples}</span>
            </li>
          ))}
        </ul>
        <p className="mt-3 text-sm text-muted">
          <Link to={monitoringPath('coverage')}>See what’s watched today on Coverage.</Link>
        </p>
      </CardBody>
    </Card>
  )
}

export default function DetectionsPage() {
  const view = useMonitorView('detections')
  const { tab, filters } = view
  const detections = useDetections()
  const all = detectionRows(detections.data?.items ?? [])
  const rows = all.filter((r) => r.status === tab)
  const count = (status: string) =>
    filterRows(all, filters).filter((r) => r.status === status).length
  return (
    <MonitoringFrame
      view={view}
      rows={rows}
      tabCounts={detections.data && { new: count('new'), expected: count('expected') }}
    >
      {detections.isLoading ? (
        <ListSkeleton rows={3} />
      ) : !detections.data ? (
        <QueryError query={detections} what="detections" />
      ) : (
        <>
          <WatchNotes state={detections.data.state} />
          {/* Rows from before the watch stopped still show; with none, the state says it all. */}
          {(detections.data.state.running || all.length > 0) && (
            <MonitorRows
              rows={filterRows(rows, filters)}
              label="Detections"
              empty={EMPTY[tab]}
              parts={DETECTION_PARTS}
            />
          )}
          <NotWatchedYet />
        </>
      )}
    </MonitoringFrame>
  )
}
