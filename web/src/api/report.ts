// Shapes of GET /api/reports/:scan_id (api/app/services/reports.py): the report built from what ran
// in the scan. The API types it as a plain object, so the report components share these.
// Uses: src/api/types, lib/sbomText. Used by: src/components/report/*, pages/reports/ReportPage,
// src/api/hooks.
import type { SbomCounts } from '@/lib/sbomText'
import type { App, Finding, Scan } from './types'

export type Sev = 'critical' | 'medium' | 'info'
export type OutcomeKind =
  'done' | 'blocked' | 'partial' | 'crashed' | 'setup' | 'not_applicable' | 'failed'

export interface Outcome {
  kind: OutcomeKind
  label: string
  note: string
  progress: string
  /** A link ({label, to}), an outside page ({label, href}) or a re-run of one check ({label, rerun}). */
  action: { label: string; to?: string; href?: string; rerun?: string } | null
}


/** One of the built-in next steps: an open issue to fix first, with the row it jumps to. */
export interface NextStep {
  key: string
  code: string
  title: string
  severity: Sev
  group: string
  group_name: string
  finding_id: number | null
  finding_ids: number[]
  /** Known to be exploited (CISA KEV), when the finding's evidence says so. */
  kev: boolean
  epss: number | null
  came_back: boolean
  is_new: boolean
}

/** The summary every report has, written from its data with no AI model
 * (api/app/services/report_summary.py). */
export interface BuiltInSummary {
  summary: string
  /** The same as short labelled lines, shown as bullets (missing on a re-check or a live report). */
  points?: { label: string; text: string }[]
  next_steps: NextStep[]
  /** What wasn't checked or didn't finish cleanly, in one line; null when everything ran. */
  not_checked: string | null
  source: 'built-in'
}

export interface Snippet {
  lang: string
  code: string
}

export interface Row extends Finding {
  key: string
  code: string
  code_name: string
  group: string
  subgroup: number
  where: string
  locations: string[]
  count: number
  finding_ids: number[]
  /** Findings merged in as "also found by"; marking the row as expected takes them along. */
  also_ids?: number[]
  source_label: string
  /** ZAP's own confidence in words, on a ZAP row; the row's `confidence` is SecFlash's level. */
  zap_confidence?: string | null
  possible: boolean
  also_found_by: string[]
  is_new: boolean
  found: string
  evidence_text: string
  /** Where the explanation comes from: preset (ours), check (the scanner's), or none. */
  text: 'preset' | 'check' | 'none'
  preset: {
    why: string
    steps: string[]
    snippet: Snippet | null
    /** The fix per stack, when-it-may-be-a-false-alarm note and references (optional: older
     * saved reports lack them). */
    examples?: Snippet[]
    false_alarm?: string
    refs?: { label: string; url: string }[]
  } | null
  devices: string[]
  points: number
  recheckable: boolean
}

export interface Sub {
  number: number
  name: string
  range: string
  lighthouse: number | null
  note: string | null
  ran: boolean
  outcome: Outcome | null
  rows: Row[]
  passed: string[]
  /** Facts seen about the host (Nuclei "detect" results): not issues, not scored. */
  facts?: HostFact[]
  /** Security's Code subgroup: this scan's SBOM counts and the app's newest SBOM download. */
  sbom?: SbomInfo | null
  /** Security's Code subgroup: what the code scan could not read, one sentence each. */
  notes?: string[]
  empty: string | null
}

export interface SbomInfo extends SbomCounts {
  href: string
}

export interface HostFact {
  finding_id: number
  title: string
  /** What was seen, masked like every extracted value. */
  values: string[]
  where: string
  template: string
}

export interface NotChecked {
  name: string
  reason: string
  action?: { label: string; to: string }
}

export interface Device {
  key: string
  label: string
  score: number | null
  subgroups: Sub[]
}

export interface ReportGroup {
  key: string
  code: string
  name: string
  blurb: string
  how: string
  score: number | null
  /** How many of the group's checks looked, of those in this report; null on a report from
   * before the figure was kept. */
  basis?: { ran: number; of: number; carried?: boolean } | null
  /** Why there is no score: the checks that carry the group couldn't run. */
  no_score?: string | null
  delta: number | null
  counts: Record<Sev, number>
  passed_count: number
  clean: boolean
  outcome: Outcome | null
  not_checked: NotChecked[]
  subgroups?: Sub[]
  devices?: Device[]
  shared?: Sub[]
  /** Speed only: the pages the speed test measured, with each device's score. */
  pages?: TestedPage[]
}

export interface TestedPage {
  url: string
  scores: Record<string, number | null>
}

export interface RanLine {
  kind: string
  label: string
  attack: boolean
  duration_s: number | null
  note: string
  outcome: Outcome
}

export interface ChangeItem {
  code: string
  title: string
  finding_id: number
  /** The report row it belongs to (there while the finding is open). */
  key?: string
  open?: boolean
}

export interface CompareItem {
  finding_id: number
  code: string | null
  check_id: string
  title: string
  severity: Sev
  location: string
}

export interface ParentCompare {
  parent_id: number
  parent_name: string
  parent_url: string
  /** The parent's newest finished report; null when it has none (every issue counts as new). */
  parent_scan_id: number | null
  parent_scanned: boolean
  new_vs_parent_counts: Record<'critical' | 'medium' | 'info', number>
  new_vs_parent: CompareItem[]
  only_on_parent_counts: Record<'critical' | 'medium' | 'info', number>
  only_on_parent: CompareItem[]
}

export interface HostBlockInfo {
  vendor: string
  kind: string
  evidence: string
  check: string
  check_label: string
  at?: string
  docs: string
}

/** Open issues in one OWASP Top 10 category (the report's OWASP line). */
export interface OwaspCount {
  id: string
  name: string
  url: string
  count: number
}

export interface ReportData {
  scan: Scan
  app: App
  /** Open issues per OWASP Top 10 category, only those with any (missing on older API builds). */
  owasp?: { title: string; categories: OwaspCount[] }
  scores: Record<string, number | null>
  checks: Record<string, { new: number; fixed: number; came_back: number; still_open: number }>
  fix_first: Row[]
  open: Finding[]
  fixed_in_scan: Finding[]
  is_latest: boolean
  report: {
    id: string
    title: string
    mode: 'full' | 'compact'
    kind_label: string
    /** Started by a commit and ran only the code scan: the other groups weren't part of it. */
    commit_code_scan?: boolean
    /** The newest report of the app that had the other groups, when there is one. */
    other_groups?: { id: number; finished_at: string | null } | null
    started_at: string | null
    finished_at: string | null
    duration_s: number | null
    checks_count: number
    started_by: string
    attack: boolean
    generated_at: string
    version: string
  }
  previous: { id: number; finished_at: string; overall: number | null } | null
  overall: {
    score: number | null
    delta: number | null
    groups_counted: number
    groups_total: number
  }
  severity: Record<Sev, number>
  /** Per severity, how many rows are at each confidence level (missing on an older answer). */
  severity_confidence?: Record<Sev, Record<string, number>>
  host_block: HostBlockInfo | null
  groups: ReportGroup[]
  not_checked: { key: string; name: string; kinds: string[] }[]
  compact_rows: Row[]
  changes: {
    since_scan_id: number
    since: string
    fixed: ChangeItem[]
    new: ChangeItem[]
    /** Fixed before, open again (older reports fold these into new). */
    came_back?: ChangeItem[]
  } | null
  /** A preview's report: what it has that its parent app doesn't, and the other way round. */
  parent_compare?: ParentCompare | null
  ran: RanLine[]
  codes_help: { name: string; code: string; subgroups: { number: number; name: string }[] }[]
  /** The built-in summary and next steps (always there; reports saved before it may lack it). */
  summary?: BuiltInSummary
}
