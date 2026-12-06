// Changes (/monitoring/changes): issues your scans found appearing, getting fixed or coming back,
// from each issue's real timeline, what the hourly look saw change on an app itself (DNS,
// certificate, security headers, scripts) and what a hosting check saw change in an account
// (firewall rules and watched settings), with changes per day (or per hour on the 24-hour range).
// It says plainly that changes on servers aren't tracked here, when the hourly checks are off,
// when the last look couldn't read something, and, with a project or app picked (the scope picker),
// that hosting accounts belong to no project so their changes aren't in this list.
// Uses: hooks-monitoring, EmptyState (StateNote), QueryError, skeletons, FeedNotes (FeedCapNote,
// DriftNotes),
// MonitoringLayout (MonitoringFrame), MonitorRows, charts, lib/monitorCharts, lib/monitorFeed,
// lib/monitorFilters, useMonitorView. Used by: src/App.tsx routes.
import { useDriftStatus, useMonitorFeed } from '@/api/hooks-monitoring'
import { StateNote } from '@/components/EmptyState'
import { QueryError } from '@/components/QueryError'
import { ListSkeleton } from '@/components/skeletons'
import { countByBucket, timeBuckets } from '@/lib/monitorCharts'
import { CHANGE_LABEL, changeRows } from '@/lib/monitorFeed'
import { filterRows } from '@/lib/monitorFilters'
import { useMonitorScope } from '@/lib/monitorScope'
import { type Series, TimeChart } from './charts'
import { DriftNotes, FeedCapNote } from './FeedNotes'
import { MonitoringFrame } from './MonitoringLayout'
import { MonitorRows } from './MonitorRows'
import type { MonitorRow } from './types'
import { useMonitorView } from './useMonitorView'

const CHANGE_SERIES: Series[] = [
  { key: CHANGE_LABEL.new, label: CHANGE_LABEL.new, color: 'var(--chart-1)' },
  { key: CHANGE_LABEL.fixed, label: CHANGE_LABEL.fixed, color: 'var(--chart-2)' },
  { key: CHANGE_LABEL.came_back, label: CHANGE_LABEL.came_back, color: 'var(--chart-3)' },
  { key: CHANGE_LABEL.changed, label: CHANGE_LABEL.changed, color: 'var(--chart-4)' },
]
const CHANGE_KEYS = CHANGE_SERIES.map((s) => s.key)

/** What each tab lists. A changed setting is an app's own or a hosting account's. */
const TAB_SHOWS: Record<string, (r: MonitorRow) => boolean> = {
  all: () => true,
  new: (r) => r.kind === CHANGE_LABEL.new,
  fixed: (r) => r.kind === CHANGE_LABEL.fixed,
  back: (r) => r.kind === CHANGE_LABEL.came_back,
  app: (r) => r.kind === CHANGE_LABEL.changed && r.source.type === 'app',
  hosting: (r) => r.source.type === 'cloud',
}

export default function ChangesPage() {
  const view = useMonitorView('changes')
  const { tab, filters } = view
  const feed = useMonitorFeed()
  const drift = useDriftStatus()
  const scope = useMonitorScope()
  // The notes about what the last look couldn't read name apps: only the scope's own.
  const inScope = (appId: number) =>
    scope.projectId === null ||
    scope.apps.some(
      (a) =>
        a.id === appId &&
        a.project_id === scope.projectId &&
        (scope.appId === null || a.id === scope.appId),
    )
  const driftShown = drift.data && {
    ...drift.data,
    unread: drift.data.unread.filter((u) => inScope(u.app_id)),
  }
  const rows = changeRows(feed.data ?? []).filter(TAB_SHOWS[tab] ?? TAB_SHOWS.all)
  const shown = filterRows(rows, filters)
  const data = countByBucket(shown, timeBuckets(filters.time), (r) => r.kind ?? '', CHANGE_KEYS)
  return (
    <MonitoringFrame view={view} rows={rows}>
      <StateNote tone="info">Changes on servers aren’t tracked here yet.</StateNote>
      {scope.projectId !== null && tab === 'hosting' && (
        <StateNote tone="info">
          Hosting accounts belong to no project. Pick All projects to see their changes.
        </StateNote>
      )}
      <DriftNotes status={driftShown} />
      <FeedCapNote count={feed.data?.length ?? 0} />
      {feed.isLoading ? (
        <ListSkeleton rows={3} />
      ) : !feed.data ? (
        <QueryError query={feed} what="changes" />
      ) : (
        <>
          <TimeChart
            title={`Changes per ${filters.time === '24h' ? 'hour' : 'day'}`}
            data={data}
            series={CHANGE_SERIES}
            noun="changes"
          />
          <MonitorRows rows={shown} label="Changes" empty="Nothing changed in this range." />
        </>
      )}
    </MonitoringFrame>
  )
}
