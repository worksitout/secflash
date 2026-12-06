// Repo updates (/monitoring/repo-updates): what each push left in the open, from the code scans that
// pushes started, and what each pull request's review found the change adds (one row per pull
// request, also when the review couldn't run). Issues added per repo compares the repos; picking one
// in the filter bar shows its pushes as a timeline; both charts count pushes only. Flagged holds
// what needs action, Packages the holes in dependencies and the pull requests that touch packages.
// With no repo connected it says so instead of looking clean.
// Uses: react-router, lucide-react, hooks-monitoring, EmptyState, QueryError, skeletons, ui/button,
// FeedNotes (FeedCapNote), MonitoringLayout (MonitoringFrame), MonitorRows, charts,
// lib/monitorCharts, lib/monitorFeed, lib/monitorFilters, lib/monitoringPages, useMonitorView.
// Used by: src/App.tsx routes.
import { GitBranch } from 'lucide-react'
import { Link } from 'react-router'
import { useMonitorFeed, useReviews } from '@/api/hooks-monitoring'
import { EmptyState } from '@/components/EmptyState'
import { QueryError } from '@/components/QueryError'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { issuesPerRepo, pushTimeline } from '@/lib/monitorCharts'
import { repoRows, reviewRows } from '@/lib/monitorFeed'
import { filterRows } from '@/lib/monitorFilters'
import { MONITORING_SETUP } from '@/lib/monitoringPages'
import { ChartCard, ChartNote, RankedChart, SEVERITY_SERIES, TimeChart } from './charts'
import { FeedCapNote } from './FeedNotes'
import { MonitoringFrame } from './MonitoringLayout'
import { MonitorRows } from './MonitorRows'
import type { MonitorRow } from './types'
import { useMonitorView } from './useMonitorView'

const inTab = (r: MonitorRow, tab: string) =>
  tab === 'packages' ? r.packages : r.severity !== 'info'

const newestFirst = (a: MonitorRow, b: MonitorRow) => b.at.localeCompare(a.at)

export default function RepoUpdatesPage() {
  const view = useMonitorView('repo-updates')
  const { tab, filters, sources } = view
  const feed = useMonitorFeed()
  const reviews = useReviews()
  const pushes = repoRows(feed.data ?? []).filter((r) => inTab(r, tab))
  const rows = [...pushes, ...reviewRows(reviews.data ?? []).filter((r) => inTab(r, tab))].sort(
    newestFirst,
  )
  const shown = filterRows(rows, filters)
  const fromPushes = shown.filter((r) => !r.review)
  const perRepo = issuesPerRepo(fromPushes)
  const one = perRepo[0]
  if (sources.ready && sources.repos.length === 0)
    return (
      <MonitoringFrame view={view} rows={[]}>
        <EmptyState
          icon={GitBranch}
          title="No repo connected"
          text="Connect a repo to an app and SecFlash scans each new push and shows what it left in the open."
          action={
            <Button asChild variant="secondary" size="sm">
              <Link to={MONITORING_SETUP}>Open setup steps</Link>
            </Button>
          }
        />
      </MonitoringFrame>
    )
  return (
    <MonitoringFrame view={view} rows={rows}>
      {feed.isLoading ? (
        <ListSkeleton rows={3} />
      ) : !feed.data ? (
        <QueryError query={feed} what="repo updates" />
      ) : (
        <>
          <FeedCapNote count={feed.data.length} />
          <div className="grid grid-cols-2 items-start gap-4">
            <RankedChart
              title="Issues added per repo"
              data={perRepo.map((r) => ({ label: r.label, value: r.issues }))}
              label="Issues"
              fallback={
                one
                  ? `${one.label} added ${one.issues} ${one.issues === 1 ? 'issue' : 'issues'} in this range.`
                  : 'No push added an issue in this range.'
              }
            />
            {filters.repo ? (
              <TimeChart
                title={`Pushes to ${filters.repo}`}
                data={pushTimeline(fromPushes)}
                series={SEVERITY_SERIES}
                noun="issues"
              />
            ) : (
              <ChartCard title="Pushes">
                <ChartNote>Pick a repo above to see its pushes.</ChartNote>
              </ChartCard>
            )}
          </div>
          {reviews.isError && <QueryError query={reviews} what="pull request reviews" />}
          <MonitorRows
            rows={shown}
            label="Repo updates"
            empty="No push or pull request added an issue in this range."
          />
        </>
      )}
    </MonitoringFrame>
  )
}
