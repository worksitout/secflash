// What the report's print page gets while the worker's Chromium turns it into a PDF: one answer
// from POST /api/render/report for the one-time token in X-Render-Token (no session cookie). The
// shapes mirror api/app/services/report_pdf.py (render_bundle) and report_customer.py.
// Uses: src/api/client, src/api/report, src/api/controls. Used by: pages/render/*.
import { api, call } from './client'
import type { ControlsView } from './controls'
import type { OutcomeKind, ReportData, Sev } from './report'

export interface PdfBrand {
  /** Empty: SecFlash's own wordmark. */
  name: string
  /** A PNG data URI, or null. */
  logo: string | null
  paper: 'a4' | 'letter'
}

/** One part of a group: checked, not checked, or how its check ended. */
export interface CustomerPart {
  name: string
  state: 'checked' | 'not_checked' | Exclude<OutcomeKind, 'done'>
  label: string
}

export interface CustomerGroup {
  key: string
  name: string
  blurb: string
  score: number | null
  counts: Record<Sev, number>
  passed_count: number
  parts: CustomerPart[]
}

export interface CustomerCheck {
  label: string
  attack: boolean
  outcome: OutcomeKind
  outcome_label: string
}

/** The customer version: scores, counts and what ran. Nothing that was found. */
export interface CustomerReport {
  app: { name: string; host: string }
  report: {
    id: string
    kind_label: string
    started_at: string | null
    finished_at: string | null
    attack: boolean
  }
  overall: { score: number | null; groups_counted: number; groups_total: number }
  severity: Record<Sev, number>
  /** Per severity, how many are at each confidence level (missing on an older answer). */
  severity_confidence?: Record<Sev, Record<string, number>>
  groups: CustomerGroup[]
  not_checked: string[]
  checks: CustomerCheck[]
  summary: string[]
}

export interface RenderBundle {
  variant: 'full' | 'customer' | 'controls'
  branding: PdfBrand
  generated_at: string
  report?: ReportData
  customer?: CustomerReport
  /** The evidence pack: the report by NIST SP 800-53 control. */
  controls?: ControlsView
  /** A large report: the findings written out in full, and how many are listed by title only. */
  cut?: { keys: string[]; listed_only: number } | null
}

/** Trade the one-time token for the page's data. It works once. */
export async function fetchRenderBundle(token: string): Promise<RenderBundle> {
  return (await call(
    api.POST('/api/render/report', { params: { header: { 'X-Render-Token': token } } }),
  )) as unknown as RenderBundle
}
