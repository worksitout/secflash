// Monitoring filters <-> URL query string (?project=&app=&repo=&server=&severity=critical&time=30d
// &q=ssh), in the style of lib/issueFilters. Defaults stay out of the URL. They survive moving
// between Monitoring pages (carryFilters), so a filter a page doesn't show is kept but never applied
// there (pageFilters). filterRows applies them to any row with a source, a severity and a time.
// project and app are the scope picker's ids (lib/monitorScope): they ride along here untouched,
// no page lists them as a dropdown, and the server does that narrowing.
// Uses: nothing. Used by: pages/monitoring (useMonitorView, FilterBar, sidebar, charts).
export interface MonitorFilters {
  project: string
  app: string
  repo: string
  server: string
  severity: string
  time: string
  q: string
}

/** The dropdowns a page can show. Severity, time and search are on every page. */
export type SourceFilter = 'project' | 'app' | 'repo' | 'server'

export const MONITOR_TIMES = [
  ['24h', 'Last 24 hours'],
  ['7d', 'Last 7 days'],
  ['30d', 'Last 30 days'],
] as const

export const MONITOR_SEVERITIES = [
  ['critical', 'Critical'],
  ['medium', 'Medium'],
  ['info', 'Info'],
] as const

const HOUR_MS = 3_600_000
const WINDOW_HOURS: Record<string, number> = { '24h': 24, '7d': 24 * 7, '30d': 24 * 30 }

export const DEFAULT_MONITOR_FILTERS: MonitorFilters = {
  project: '',
  app: '',
  repo: '',
  server: '',
  severity: '',
  time: '7d',
  q: '',
}

const KEYS = Object.keys(DEFAULT_MONITOR_FILTERS) as (keyof MonitorFilters)[]
const SOURCE_FILTERS: SourceFilter[] = ['project', 'app', 'repo', 'server']

export function readMonitorFilters(params: URLSearchParams): MonitorFilters {
  const get = (k: keyof MonitorFilters) => params.get(k) ?? DEFAULT_MONITOR_FILTERS[k]
  const severity = get('severity')
  const time = get('time')
  return {
    project: get('project'),
    app: get('app'),
    repo: get('repo'),
    server: get('server'),
    severity: MONITOR_SEVERITIES.some(([s]) => s === severity) ? severity : '',
    time: time in WINDOW_HOURS ? time : DEFAULT_MONITOR_FILTERS.time,
    q: get('q'),
  }
}

/** The filters as a query string; `tab` keeps the page's tab. */
export function writeMonitorFilters(f: MonitorFilters, tab = ''): URLSearchParams {
  const params = new URLSearchParams()
  if (tab) params.set('tab', tab)
  for (const k of KEYS) {
    if (f[k] && f[k] !== DEFAULT_MONITOR_FILTERS[k]) params.set(k, f[k])
  }
  return params
}

export const isMonitorFiltered = (f: MonitorFilters) =>
  KEYS.some((k) => f[k] !== DEFAULT_MONITOR_FILTERS[k])

export const clearedMonitorFilters = (): MonitorFilters => ({ ...DEFAULT_MONITOR_FILTERS })

/** The filters a page really applies: dropdowns it doesn't show count as not set. */
export function pageFilters(f: MonitorFilters, shown: SourceFilter[]): MonitorFilters {
  const out = { ...f }
  for (const k of SOURCE_FILTERS) if (!shown.includes(k)) out[k] = ''
  return out
}

/** How long a range is, in hours. */
export const rangeHours = (time: string): number => WINDOW_HOURS[time]

export interface FilterableRow {
  severity: string
  title: string
  source: { type: string; name: string; project: string }
  at: string
  /** Extra words the search box looks through. */
  words?: string
  /** Counts for as long as it stays open, not just when it started (a threat). */
  openUntilFixed?: boolean
  fixedAt?: string
}

function inWindow(r: FilterableRow, from: number): boolean {
  if (!r.openUntilFixed) return Date.parse(r.at) >= from
  return !r.fixedAt || Date.parse(r.fixedAt) >= from
}

function pickedSource(r: FilterableRow, f: MonitorFilters): boolean {
  const picks = [
    ['app', f.app],
    ['repo', f.repo],
    ['server', f.server],
  ].filter(([, name]) => name)
  // Picks add up: an app and a repo show both, not nothing.
  return picks.length === 0 || picks.some(([k, n]) => r.source.type === k && r.source.name === n)
}

export function filterRows<T extends FilterableRow>(
  rows: T[],
  f: MonitorFilters,
  now = Date.now(),
): T[] {
  const from = now - rangeHours(f.time) * HOUR_MS
  const q = f.q.trim().toLowerCase()
  return rows.filter(
    (r) =>
      (!f.project || r.source.project === f.project) &&
      pickedSource(r, f) &&
      (!f.severity || r.severity === f.severity) &&
      inWindow(r, from) &&
      (!q || `${r.title} ${r.source.name} ${r.words ?? ''}`.toLowerCase().includes(q)),
  )
}

/** The filters of a URL's query, without the tab: for a link to another Monitoring page. */
export function carryFilters(search: string): string {
  const params = new URLSearchParams(search)
  params.delete('tab')
  const text = params.toString()
  return text ? `?${text}` : ''
}

/** The same query opened on one tab. */
export function monitorSearch(search: string, tab: string): string {
  const params = new URLSearchParams(carryFilters(search))
  params.set('tab', tab)
  return `?${params.toString()}`
}
