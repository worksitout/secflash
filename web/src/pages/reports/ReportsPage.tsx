// ReportsPage (/reports): reports across all apps with live status, filters and the New report
// button; each row opens its report (filling in live while it runs). AppReportsPage
// (/apps/:id/reports) is the same list for one app, inside the app sidebar. Filters (app, time,
// status, started by, check) live in the URL like the Issues filters and are applied by the API
// (a report is a scan there), so "Load more" pages through the filtered list. Code scans a commit
// started are left out until "With commit code scans" is picked (?commits=1).
// Uses: hooks.useScans, lib/scanFilters, lib/timeWindow, lib/scanChecks, lib/utils (knownApp),
// NewScanButton, ScanRow, ClearFilters, EmptyState, QueryError, LiveRegion (the result count),
// AppLayout context.
// Used by: App.tsx.
import { Radar, SearchX } from 'lucide-react'
import { useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { useScans, useApps } from '@/api/hooks'
import type { App } from '@/api/types'
import { ClearFilters } from '@/components/ClearFilters'
import { EmptyState } from '@/components/EmptyState'
import { NewScanButton } from '@/components/NewScanDialog'
import { LiveRegion, countText } from '@/components/LiveRegion'
import { PageHeader } from '@/components/PageHeader'
import { QueryError } from '@/components/QueryError'
import { ScanListHead, ScanRow } from '@/components/ScanRow'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { ChipTabs } from '@/components/ui/chip-tabs'
import { Select } from '@/components/ui/select'
import { useAppContext } from '@/pages/app/AppLayout'
import { LIST_ROWS, usePageSize } from '@/lib/pageSize'
import { ALL_CHECKS } from '@/lib/scanChecks'
import {
  type ScanFilterState,
  isScanFiltered,
  readScanFilters,
  SCAN_STATUSES,
  scanQuery,
  STARTED_BY,
  writeScanFilters,
} from '@/lib/scanFilters'
import { TIME_WINDOWS } from '@/lib/timeWindow'
import { knownApp } from '@/lib/utils'
import { LoadMoreFooter } from '@/components/ListFooter'

const PAGE = LIST_ROWS.reports
// The API refuses limit > 500 (it answers 422), so stop offering more there.
const MAX_ROWS = 500

export default function ReportsPage() {
  return <ReportsList />
}

export function AppReportsPage() {
  return <ReportsList app={useAppContext()} />
}

function ReportsList({ app }: { app?: App }) {
  const size = usePageSize(PAGE)
  // How many pages Load more has added, for this page size (a new size starts over).
  const [grown, setGrown] = useState({ size, pages: 1 })
  const pages = grown.size === size ? grown.pages : 1
  const limit = Math.min(pages * size, MAX_ROWS)
  const startOver = () => setGrown({ size, pages: 1 })
  const [params, setParams] = useSearchParams()
  const apps = useApps()
  const inUrl = readScanFilters(params)
  const filters = { ...inUrl, app: knownApp(inUrl.app, apps.data) }
  const appId = app?.id ?? (filters.app ? Number(filters.app) : undefined)
  const scans = useScans(appId, limit, scanQuery(filters))
  const active = (apps.data ?? []).filter((s) => s.status === 'active')
  const rows = scans.data ?? []
  const filtered = isScanFiltered(filters, !!app)

  const update = (patch: Partial<ScanFilterState>) => {
    startOver()
    setParams(writeScanFilters({ ...filters, ...patch }), { replace: true })
  }
  const clear = () => {
    startOver()
    setParams({}, { replace: true })
  }

  return (
    <div className="max-w-6xl">
      <PageHeader
        title="Reports"
        actions={
          app ? (
            <NewScanButton appId={app.id} disabled={app.status !== 'active'} />
          ) : (
            <NewScanButton disabled={active.length === 0} />
          )
        }
      />
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          {!app && (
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
            aria-label="Time"
            value={filters.time}
            onValueChange={(v) => update({ time: v })}
            className="w-40"
          >
            {TIME_WINDOWS.map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Status"
            value={filters.status}
            onValueChange={(v) => update({ status: v })}
            className="w-52"
          >
            {SCAN_STATUSES.map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Started by"
            value={filters.by}
            onValueChange={(v) => update({ by: v })}
            className="w-44"
          >
            {STARTED_BY.map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Check"
            value={filters.check}
            onValueChange={(v) => update({ check: v })}
            className="w-56"
          >
            <option value="">Any check</option>
            {ALL_CHECKS.map((c) => (
              <option key={c.kind} value={c.kind}>
                {c.title}
              </option>
            ))}
          </Select>
          <ChipTabs
            label="Code scans after commits"
            value={filters.commits}
            onChange={(v) => update({ commits: v })}
            tabs={[
              { value: '', label: 'Without commit code scans' },
              { value: '1', label: 'With commit code scans' },
            ]}
          />
          {filtered && <ClearFilters onClick={clear} />}
        </div>

        <LiveRegion
          text={scans.data ? `${countText(rows.length, 'report', rows.length >= limit)} shown` : ''}
        />
        {scans.isLoading && <ListSkeleton rows={5} />}
        <QueryError query={scans} what="the reports" />
        {scans.data?.length === 0 &&
          (filtered ? (
            <EmptyState
              icon={SearchX}
              title="No reports match"
              text="Try a longer time range or another filter."
              action={
                <Button variant="secondary" onClick={clear}>
                  Clear filters
                </Button>
              }
            />
          ) : app ? (
            <EmptyState
              icon={Radar}
              title="No reports of this app yet"
              text="Pick what to check with New report."
              action={
                <NewScanButton
                  appId={app.id}
                  label="Run first report"
                  disabled={app.status !== 'active'}
                />
              }
            />
          ) : (
            <EmptyState
              icon={Radar}
              title="No reports yet"
              text="Start a report from an app."
              action={
                <Button asChild>
                  <Link to="/apps">Go to Apps</Link>
                </Button>
              }
            />
          ))}
        {rows.length > 0 && (
          <Card>
            <ScanListHead showApp={!app} />
            {rows.map((s) => (
              <ScanRow key={s.id} scan={s} showApp={!app} />
            ))}
            <LoadMoreFooter
              rows={PAGE}
              shown={rows.length}
              more={rows.length >= limit && limit < MAX_ROWS}
              onMore={() => setGrown({ size, pages: pages + 1 })}
            />
          </Card>
        )}
      </div>
    </div>
  )
}
