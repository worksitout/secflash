// FilterBar: the one filter row of the Monitoring area, under the page's header. First the Show
// dropdown on a page whose views only narrow its list (Changes: All, New, Fixed, Came back…;
// Detections: New, Expected; Threats; Repo updates), with each view's count when the page gives
// it; then the time range, the source dropdowns this page applies (lib/monitoringPages), the
// search box, and the severity
// chips with their counts and Clear filters. Everything lives in the URL (useMonitorView). The
// project and the app aren't here: the scope picker in the header sets them for every page, and
// the repo and server lists already hold only what is in that scope (sources).
// Uses: ClearFilters, ui/chip-tabs, ui/input (Select), ui/search, lib/monitorFilters,
// useMonitorView. Used by: MonitoringFrame.
import { ClearFilters } from '@/components/ClearFilters'
import { ChipTabs } from '@/components/ui/chip-tabs'
import { Select } from '@/components/ui/select'
import { SearchInput } from '@/components/ui/search'
import {
  MONITOR_SEVERITIES,
  MONITOR_TIMES,
  type SourceFilter,
  filterRows,
  isMonitorFiltered,
} from '@/lib/monitorFilters'
import type { MonitorRow } from './types'
import type { MonitorView } from './useMonitorView'

const DROPDOWNS: { key: Exclude<SourceFilter, 'project' | 'app'>; label: string; all: string }[] = [
  { key: 'repo', label: 'Repo', all: 'All repos' },
  { key: 'server', label: 'Server', all: 'All servers' },
]

/** The page's views as one dropdown, when they only narrow its list (Changes: All, New, Fixed…). */
function ShowFilter({ view, counts }: { view: MonitorView; counts?: Record<string, number> }) {
  const { page, tab, setTab } = view
  if (page.places || page.tabs.length === 0) return null
  return (
    <Select aria-label="Show" value={tab} onValueChange={setTab} className="w-48">
      {page.tabs.map((t) => (
        <option key={t.id} value={t.id}>
          {counts?.[t.id] !== undefined ? `${t.label} (${counts[t.id]})` : t.label}
        </option>
      ))}
    </Select>
  )
}

export function FilterBar({
  view,
  rows,
  counts,
}: {
  view: MonitorView
  rows: MonitorRow[]
  /** How many rows each view holds, by view id, for the Show dropdown. */
  counts?: Record<string, number>
}) {
  const { page, filters, sources, update, clear } = view
  const lists = { repo: sources.repos, server: sources.servers }
  const search = (
    <SearchInput
      label={`Search ${page.label.toLowerCase()}`}
      placeholder="Search"
      value={filters.q}
      onChange={(q) => update({ q })}
      className="w-52"
    />
  )
  if (page.searchOnly)
    return (
      <div className="mb-4 flex flex-wrap gap-3">
        <ShowFilter view={view} counts={counts} />
        {search}
      </div>
    )
  const inScope = filterRows(rows, { ...filters, severity: '' })
  const count = (severity: string) => inScope.filter((r) => r.severity === severity).length
  return (
    <div className="mb-4 space-y-3">
      <div className="flex flex-wrap gap-3">
        <ShowFilter view={view} counts={counts} />
        <Select
          aria-label="Time range"
          value={filters.time}
          onValueChange={(v) => update({ time: v })}
          className="w-40"
        >
          {MONITOR_TIMES.map(([value, label]) => (
            <option key={value} value={value}>
              {label}
            </option>
          ))}
        </Select>
        {DROPDOWNS.filter((d) => page.filters.includes(d.key)).map((d) => (
          <Select
            key={d.key}
            aria-label={d.label}
            value={filters[d.key]}
            onValueChange={(v) => update({ [d.key]: v })}
            className="w-44"
          >
            <option value="">{d.all}</option>
            {lists[d.key].map((s) => (
              <option key={s.name} value={s.name}>
                {s.name}
              </option>
            ))}
          </Select>
        ))}
        {search}
      </div>
      <ChipTabs
        label="Severity"
        value={filters.severity}
        onChange={(severity) => update({ severity })}
        tabs={[
          { value: '', label: 'All', count: inScope.length },
          ...MONITOR_SEVERITIES.map(([value, label]) => ({
            value,
            label,
            severity: value,
            count: count(value),
          })),
        ]}
      >
        {isMonitorFiltered(filters) && <ClearFilters onClick={clear} />}
      </ChipTabs>
    </div>
  )
}
