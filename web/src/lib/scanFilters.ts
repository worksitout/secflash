// Reports-list filters <-> URL query string (?app=2&time=7d&status=failed&by=schedule&check=tls),
// and the API query they turn into. Code scans a commit started are left out unless ?commits=1
// (or the filters ask for commits or the code scan). Defaults (everything) leave the URL clean, like the Issues
// filters. "Started by" groups the triggers: people (manual and first reports), the schedule,
// a new commit, a re-check of one issue, and MCP (an AI assistant). startedByLabel() names one
// report's trigger with the same words, reportKindLabel() its kind ("Full report"), for the report
// rows, the report's Run details and Ctrl+K. (A report is a scan in the API: /api/scans.)
// Uses: lib/timeWindow, lib/scanChecks, api/hooks (ScanQuery type). Used by: Reports pages and
// their tests, ScanRow, report/RunDetails, CommandBar, AppAccordion.
import type { ScanQuery } from '@/api/hooks'
import { ALL_CHECKS } from '@/lib/scanChecks'
import { windowHours } from '@/lib/timeWindow'

export interface ScanFilterState {
  app: string
  time: string
  status: string
  by: string
  check: string
  /** '1' lists the code scans commits started too; they are left out by default. */
  commits: string
}

export const DEFAULT_SCAN_FILTERS: ScanFilterState = {
  app: '',
  time: '',
  status: '',
  by: '',
  check: '',
  commits: '',
}

export const COMMIT_CODE_LABEL = 'Code scan after a commit'

export const SCAN_STATUSES = [
  ['', 'Any status'],
  ['running', 'Running or queued'],
  ['done', 'Done'],
  ['partial', 'Done, some checks failed'],
  ['failed', 'Failed'],
  ['cancelled', 'Cancelled'],
] as const

const STATUS_QUERY: Record<string, string[]> = {
  running: ['queued', 'running', 'cancelling'],
  done: ['done'],
  partial: ['partial'],
  failed: ['failed'],
  cancelled: ['cancelled'],
}

export const STARTED_BY = [
  ['', 'Started by anyone'],
  ['people', 'People'],
  ['schedule', 'Schedule'],
  ['commit', 'New commit'],
  ['recheck', 'Re-check'],
  ['mcp', 'MCP'],
] as const

const TRIGGER_QUERY: Record<string, string[]> = {
  people: ['manual', 'first', 'upload'],
  schedule: ['schedule'],
  commit: ['commit'],
  recheck: ['recheck'],
  mcp: ['mcp'],
}

const KIND_LABEL: Record<string, string> = {
  full: 'Full report',
  custom: 'Custom report',
  recheck: 'Re-check',
}

/** What a report covered, from its scan kind: "Full report", "Custom report", "Re-check", or the
 * one check's name. */
export function reportKindLabel(kind: string, commitCodeScan = false): string {
  if (commitCodeScan) return COMMIT_CODE_LABEL
  return KIND_LABEL[kind] ?? ALL_CHECKS.find((c) => c.kind === kind)?.title ?? kind
}

/** One report's trigger in the Started by words ("Person" for a manual or first report). */
export function startedByLabel(trigger: string): string {
  if (trigger === 'manual') return 'Person'
  if (trigger === 'first') return 'Person, first report'
  if (trigger === 'upload') return 'Person, uploaded file'
  const group = Object.entries(TRIGGER_QUERY).find(([, triggers]) => triggers.includes(trigger))
  return STARTED_BY.find(([value]) => value === group?.[0])?.[1] ?? trigger
}

const KEYS = Object.keys(DEFAULT_SCAN_FILTERS) as (keyof ScanFilterState)[]

export function readScanFilters(params: URLSearchParams): ScanFilterState {
  return Object.fromEntries(
    KEYS.map((k) => [k, params.get(k) ?? DEFAULT_SCAN_FILTERS[k]]),
  ) as unknown as ScanFilterState
}

export function writeScanFilters(f: ScanFilterState): URLSearchParams {
  const params = new URLSearchParams()
  for (const k of KEYS) if (f[k] && f[k] !== DEFAULT_SCAN_FILTERS[k]) params.set(k, f[k])
  return params
}

/** Any filter set other than the app (the app's own Reports page always has that one). */
export function isScanFiltered(f: ScanFilterState, ignoreApp = false): boolean {
  return KEYS.some((k) => !(ignoreApp && k === 'app') && f[k] !== DEFAULT_SCAN_FILTERS[k])
}

export function scanQuery(f: ScanFilterState): ScanQuery {
  return {
    status: STATUS_QUERY[f.status],
    trigger: TRIGGER_QUERY[f.by],
    check: f.check || undefined,
    within_hours: windowHours(f.time),
    // Asking for what commits started means wanting these too.
    commit_code: f.commits || f.by === 'commit' || f.check === 'code_scan' ? undefined : false,
  }
}
