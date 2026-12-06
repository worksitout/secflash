// IssuesPage (/issues): every issue across all apps. Filters (severity, confidence, category, OWASP
// Top 10 category, status, app, when first found), the search box and the sort (worst first,
// newest, oldest, by app) live in the URL query string. Worst first is most severe first and,
// within one severity, most confident first; the confidence chips at the end of the severity row
// pick one or more levels (Weak is the possible-false-positives view). Counts per severity come from the API for the other filters; the list loads 100 at
// a time with Load more up to the API's total. Rows can be ticked (or all shown at once) for bulk
// Re-check, Ignore…, Mark as expected, Snooze…, Assign, Reopen and Mark as fixed; status Expected
// lists what's been marked, each with Bring back, status Snoozed what is hidden until a day. The
// Assigned to filter (Anyone, Mine, Unassigned or a person) is in the URL like the others. Export downloads the filtered list as CSV or JSON.
// Opened from an app (?app=ID&from=app, the Overview tiles) it keeps that app's sidebar
// (ShellLayout), shows "<App> › Overview › Issues" with a Back to Overview button and drops the
// App filter.
// Uses: hooks.useApps, hooks-issues.useIssuePages, Breadcrumb, lib/issueFilters, lib/issueCodes
// (the OWASP categories), lib/timeWindow,
// lib/project, lib/useSelection, lib/utils (knownApp), IssueRow, BulkBar, IssueBulkActions, ExportMenu,
// ui/chip-tabs (the severity chips, with the confidence chips and ClearFilters at the end of their
// row), Confidence (ConfidenceFilter), lib/confidence, EmptyState, QueryError,
// LiveRegion (the result count, announced as filters change).
// Used by: src/App.tsx routes.
import { CircleCheck, Globe, SearchX } from 'lucide-react'
import { useMemo } from 'react'
import { Link, useSearchParams } from 'react-router'
import { CATEGORIES, CATEGORY_LABEL } from '@/api/types'
import { useApps } from '@/api/hooks'
import { type IssueSort, useIssuePages } from '@/api/hooks-issues'
import { usePeople } from '@/api/hooks-team'
import { AppBreadcrumb, CrumbsOwned } from '@/components/TopStrip'
import { BulkBar } from '@/components/BulkBar'
import { ClearFilters } from '@/components/ClearFilters'
import { ConfidenceFilter } from '@/components/Confidence'
import { EmptyState } from '@/components/EmptyState'
import { ExportMenu, exportUrl } from '@/components/ExportMenu'
import { IssueBulkActions } from '@/components/IssueBulkActions'
import { IssueRow } from '@/components/IssueRow'
import { LiveRegion, countText } from '@/components/LiveRegion'
import { PageHeader } from '@/components/PageHeader'
import { QueryError } from '@/components/QueryError'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { ChipTabs } from '@/components/ui/chip-tabs'
import { Select } from '@/components/ui/select'
import { SearchInput } from '@/components/ui/search'
import {
  type IssueFilterState,
  SORTS,
  cleared,
  isFiltered,
  readFilters,
  writeFilters,
} from '@/lib/issueFilters'
import { readConfidence, writeConfidence } from '@/lib/confidence'
import { OWASP_CATEGORIES, OWASP_TITLE } from '@/lib/issueCodes'
import { useProject } from '@/lib/project'
import { TIME_WINDOWS, windowHours } from '@/lib/timeWindow'
import { useSelection } from '@/lib/useSelection'
import { knownApp } from '@/lib/utils'
import { LoadMoreFooter } from '@/components/ListFooter'
import { LIST_ROWS } from '@/lib/pageSize'

const SEVERITIES = [
  ['critical', 'Critical'],
  ['medium', 'Medium'],
  ['info', 'Info'],
] as const

export default function IssuesPage() {
  const apps = useApps()
  const people = usePeople()
  const [params, setParams] = useSearchParams()
  const inUrl = readFilters(params)
  // Opened from an app (an Overview tile): the shell shows that app's sidebar, this page shows
  // the way back, and Clear filters keeps the app.
  const fromApp = params.get('from') === 'app' && inUrl.app !== ''
  const filters = fromApp ? inUrl : { ...inUrl, app: knownApp(inUrl.app, apps.data) }
  const app = fromApp ? apps.data?.find((a) => String(a.id) === filters.app) : undefined

  const update = (patch: Partial<IssueFilterState>) =>
    setParams(writeFilters({ ...filters, ...patch }, fromApp), { replace: true })
  const clear = () => {
    const keep = fromApp ? filters.app : ''
    setParams(writeFilters({ ...cleared(filters), app: keep }, fromApp), { replace: true })
  }

  const query = {
    app_id: filters.app ? Number(filters.app) : undefined,
    severity: filters.severity ? [filters.severity] : undefined,
    category: filters.category ? [filters.category] : undefined,
    owasp: filters.owasp ? [filters.owasp] : undefined,
    status: [filters.status],
    assignee: filters.assignee || undefined,
    confidence: filters.confidence ? readConfidence(filters.confidence) : undefined,
    q: filters.q,
    within_hours: windowHours(filters.time),
    sort: filters.sort as IssueSort,
  }
  const issues = useIssuePages(query)
  const { projectId } = useProject()
  const exportHref = (format: string) =>
    exportUrl('/api/issues/export', { ...query, project_id: projectId, format })
  const exportMenu = (
    <ExportMenu
      files={[
        { label: 'CSV', href: exportHref('csv') },
        { label: 'JSON', href: exportHref('json') },
      ]}
    />
  )
  const pages = issues.data?.pages
  const shown = useMemo(() => pages?.flatMap((p) => p.items) ?? [], [pages])
  const first = pages?.[0]
  const total = first?.total ?? 0
  const bySeverity = first?.by_severity ?? {}
  const allCount = Object.values(bySeverity).reduce((a, b) => a + b, 0)
  const ids = useMemo(() => shown.map((i) => i.id), [shown])
  const selection = useSelection(ids)
  const picked = shown.filter((i) => selection.has(i.id))
  // In an app's context its app filter is the context, not a filter to clear.
  const filtered = isFiltered(fromApp ? { ...filters, app: '' } : filters)

  return (
    <div className="max-w-6xl">
      {fromApp ? (
        <>
          <AppBreadcrumb appId={filters.app} appName={app?.name} page="Issues" />
          <CrumbsOwned>
            <PageHeader title="Issues" actions={exportMenu} />
          </CrumbsOwned>
        </>
      ) : (
        <PageHeader title="Issues" actions={exportMenu} />
      )}

      {apps.data?.length === 0 ? (
        <EmptyState
          icon={Globe}
          title="No apps yet"
          text="Issues appear here after an app's first report."
          action={
            <Button asChild>
              <Link to="/apps">Add app</Link>
            </Button>
          }
        />
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-3">
            <SearchInput
              label="Search issues"
              placeholder="Search title or location"
              value={filters.q}
              onChange={(q) => update({ q })}
              className="w-60"
            />
            <Select
              aria-label="Category"
              value={filters.category}
              onValueChange={(v) => update({ category: v })}
              className="w-40"
            >
              <option value="">All categories</option>
              {CATEGORIES.map((c) => (
                <option key={c} value={c}>
                  {CATEGORY_LABEL[c] ?? c[0].toUpperCase() + c.slice(1)}
                </option>
              ))}
            </Select>
            <Select
              aria-label="OWASP"
              title={`${OWASP_TITLE} category of the issue's code`}
              value={filters.owasp}
              onValueChange={(v) => update({ owasp: v })}
              className="w-52"
            >
              <option value="">OWASP: any</option>
              {OWASP_CATEGORIES.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.id} {c.name}
                </option>
              ))}
            </Select>
            <Select
              aria-label="Status"
              value={filters.status}
              onValueChange={(v) => update({ status: v })}
              className="w-32"
            >
              <option value="open">Open</option>
              <option value="fixed">Fixed</option>
              <option value="ignored">Ignored</option>
              <option value="expected">Expected</option>
              <option value="snoozed">Snoozed</option>
            </Select>
            <Select
              aria-label="Assigned to"
              value={filters.assignee}
              onValueChange={(v) => update({ assignee: v })}
              className="w-40"
            >
              <option value="">Anyone</option>
              <option value="me">Mine</option>
              <option value="none">Unassigned</option>
              {people.data?.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </Select>
            {!fromApp && (
              <Select
                aria-label="App"
                value={filters.app}
                onValueChange={(v) => update({ app: v })}
                className="w-44"
              >
                <option value="">All apps</option>
                {apps.data?.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </Select>
            )}
            <Select
              aria-label="Found"
              title="When the issue was first found"
              value={filters.time}
              onValueChange={(v) => update({ time: v })}
              className="w-44"
            >
              {TIME_WINDOWS.map(([value, label]) => (
                <option key={value} value={value}>
                  {value ? `Found: ${label.toLowerCase()}` : 'Found: any time'}
                </option>
              ))}
            </Select>
            <Select
              aria-label="Sort"
              value={filters.sort}
              onValueChange={(v) => update({ sort: v })}
              className="w-40"
            >
              {SORTS.map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </Select>
          </div>

          <ChipTabs
            label="Severity"
            value={filters.severity}
            onChange={(severity) => update({ severity })}
            tabs={[
              { value: '', label: 'All', count: allCount },
              ...SEVERITIES.map(([value, label]) => ({
                value,
                label,
                severity: value,
                count: bySeverity[value] ?? 0,
              })),
            ]}
          >
            <ConfidenceFilter
              className="ml-auto"
              value={readConfidence(filters.confidence)}
              onChange={(levels) => update({ confidence: writeConfidence(levels) })}
            />
            {filtered && <ClearFilters onClick={clear} />}
          </ChipTabs>

          <LiveRegion text={issues.data ? `${countText(total, 'issue')} found` : ''} />
          {issues.isLoading && <ListSkeleton rows={6} />}
          <QueryError query={issues} what="the issues" />
          {issues.data && shown.length === 0 && (
            <EmptyState
              tone={filtered ? 'neutral' : 'good'}
              icon={filtered ? SearchX : CircleCheck}
              title={filtered ? `No ${filters.status} issues match` : 'Nothing to fix'}
              text={
                filtered
                  ? 'Try another filter or clear the search.'
                  : `No open issues on ${fromApp ? (app?.name ?? 'this app') : 'any app'}. New problems show up here after a report.`
              }
              action={
                filtered ? (
                  <Button variant="secondary" onClick={clear}>
                    Clear filters
                  </Button>
                ) : undefined
              }
            />
          )}
          {shown.length > 0 && (
            <Card>
              <BulkBar selection={selection} shown={shown.length} total={total} noun="issue">
                <IssueBulkActions issues={picked} onDone={selection.clear} />
              </BulkBar>
              {shown.map((i) => (
                <IssueRow
                  key={i.id}
                  issue={i}
                  select={{ checked: selection.has(i.id), onChange: () => selection.toggle(i.id) }}
                />
              ))}
              <LoadMoreFooter
                rows={LIST_ROWS.issues}
                shown={shown.length}
                total={total}
                more={!!issues.hasNextPage}
                busy={issues.isFetchingNextPage}
                onMore={() => void issues.fetchNextPage()}
              />
            </Card>
          )}
        </div>
      )}
    </div>
  )
}
