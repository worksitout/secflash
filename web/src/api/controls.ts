// A finished report by NIST SP 800-53 control: GET /api/reports/:scan_id/controls (the shape of
// api/app/services/report_controls.py), the hook that reads it and the CSV download's address.
// Uses: @tanstack/react-query, src/api/client. Used by: report/ByControl, pages/render
// (ControlsPack, through RenderBundle), demo/routes.
import { useQuery } from '@tanstack/react-query'
import { api, call } from './client'

export interface ControlFinding {
  id: number
  code: string
  title: string
  severity: string
  /** "open", or "fixed" for one fixed in the window before the report. */
  status: string
  first_seen: string | null
  fixed_at: string | null
}

export interface ControlRow {
  /** "SC-8(1)", the way NIST writes it. */
  id: string
  name: string
  family: string
  /** The checks in this report that look at this control. */
  checks: { kind: string; label: string }[]
  open: number
  /** Fixed in the `window_days` before the report finished. */
  fixed: number
  /** The CWE classes those checks look for. */
  cwe: { id: number; name: string }[]
  /** The open ones first, then the fixed ones. */
  findings: ControlFinding[]
}

export interface ControlRun {
  kind: string
  label: string
  started_at: string | null
  duration_s: number | null
  outcome: string
  /** What the check saw, in the report's words. */
  note: string
}

export interface ControlsView {
  title: string
  version: string
  cwe_title: string
  cwe_version: string
  window_days: number
  report_id: string
  app: { name: string; host: string }
  started_at: string | null
  finished_at: string | null
  controls: ControlRow[]
  runs: ControlRun[]
}

/** The CSV download of the table. */
export const controlsCsvHref = (scanId: number) => `/api/reports/${scanId}/controls?format=csv`

export const useReportControls = (scanId: number) =>
  useQuery({
    queryKey: ['report-controls', scanId],
    queryFn: async () =>
      (await call(
        api.GET('/api/reports/{scan_id}/controls', { params: { path: { scan_id: scanId } } }),
      )) as unknown as ControlsView,
  })
