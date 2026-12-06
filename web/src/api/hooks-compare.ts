// Comparing two reports: the shape of GET /api/reports/:id/compare/:otherId (api/app/services/
// report_compare.py; the API types it as a plain object, so the shape lives here), the hook that
// fetches it, and the app's other finished reports for the Compare picker (re-checks left out).
// Uses: @tanstack/react-query, src/api/client, src/api/report, src/api/types.
// Used by: report/ComparePicker, pages/reports/ComparePage.
import { useQuery } from '@tanstack/react-query'
import { api, call } from './client'
import type { Sev } from './report'
import type { Scan } from './types'

export type Bucket = 'new' | 'came_back' | 'fixed' | 'ignored' | 'still_open'

export interface CompareSide {
  scan_id: number
  report_id: string
  kind_label: string
  started_at: string | null
  finished_at: string
  /** Whether the report kept its scores when it closed (very old ones didn't). */
  scores_kept: boolean
}

export interface CompareIssue {
  finding_id: number
  code: string | null
  check_id: string
  title: string
  severity: Sev
  location: string
  status_now: string
}

export interface ScoreChange {
  before: number | null
  after: number | null
  delta: number | null
}

export interface GroupChange extends ScoreChange {
  key: string
  code: string
  name: string
  /** The group's checks that ran are the same in both reports. */
  same_checks: boolean
}

export type SpeedMetrics = Record<
  'score' | 'lcp_ms' | 'fcp_ms' | 'tbt_ms' | 'cls' | 'si_ms' | 'total_bytes',
  number | null
>

export interface SpeedPage {
  page_url: string
  device: string
  before: SpeedMetrics
  after: SpeedMetrics
}

export interface ReportCompare {
  app: { id: number; name: string; url: string }
  before: CompareSide
  after: CompareSide
  scores: { overall: ScoreChange; groups: GroupChange[] }
  issues: Record<Bucket, CompareIssue[]> & {
    counts: Record<Bucket, Record<Sev | 'total', number>>
  }
  speed: {
    pages: SpeedPage[]
    only_before: { page_url: string; device: string }[]
    only_after: { page_url: string; device: string }[]
  }
  checks: {
    both: string[]
    only_before: string[]
    only_after: string[]
    issues_not_compared: number
  }
  listed_max: number
}

export const useCompare = (id: number, other: number) =>
  useQuery({
    queryKey: ['report-compare', id, other],
    enabled: id > 0 && other > 0,
    queryFn: async () =>
      (await call(
        api.GET('/api/reports/{scan_id}/compare/{other_id}', {
          params: { path: { scan_id: id, other_id: other } },
        }),
      )) as unknown as ReportCompare,
  })

/** The app's finished reports other than this one, newest first (re-checks left out). */
export const useOtherReports = (appId: number, scanId: number, enabled: boolean) =>
  useQuery({
    queryKey: ['scans', 'compare-picker', appId],
    enabled,
    queryFn: () =>
      call(
        api.GET('/api/scans', {
          params: { query: { app_id: appId, status: ['done'], limit: 100 } },
        }),
      ),
    select: (rows: Scan[]) => rows.filter((s) => s.id !== scanId && s.kind !== 'recheck'),
  })
