// A demo report by NIST SP 800-53 control, built the way api/app/services/report_controls.py
// builds it: the controls the checks that ran look at, open findings, findings fixed in the 30
// days before the report, and the CWE classes of the codes those checks can find.
// Uses: api/controls, lib/issueCodes, demo/fixtures (findings, reports, report-meta, scans,
// scan-plan). Used by: demo/routes.
import type { ControlFinding, ControlRow, ControlsView } from '@/api/controls'
import {
  CWE_TITLE,
  CWE_VERSION,
  cweInfo,
  ISSUE_CODES,
  type IssueCode,
  NIST_TITLE,
  NIST_VERSION,
  nistInfo,
  codeInfo,
} from '@/lib/issueCodes'
import { SEEDS, statusOf, timeline } from './findings'
import { type GroupKey, GROUP_KEYS, SOURCES } from './report-meta'
import { reportById } from './reports'
import type { Seed } from './seed'

const WINDOW_DAYS = 30
const DAY = 86_400_000

const isReportGroup = (g: string): g is GroupKey => GROUP_KEYS.some((k) => k === g)

/** The checks that can find a code: its subgroup's. */
function kindsOf(c: IssueCode): string[] {
  return isReportGroup(c.group) ? (SOURCES[c.group][c.subgroup] ?? []) : []
}

/** The NIST order: AC-2 before AC-2(4) before AC-3 before AC-22. */
function sortKey(id: string): [string, number, number] {
  const m = /^([A-Z]+)-(\d+)(?:\((\d+)\))?$/.exec(id)
  return m ? [m[1], Number(m[2]), Number(m[3] ?? 0)] : [id, 0, 0]
}
const byNist = (a: string, b: string) => {
  const [x, y] = [sortKey(a), sortKey(b)]
  return x[0].localeCompare(y[0]) || x[1] - y[1] || x[2] - y[2]
}

function fixedAt(seed: Seed): string | null {
  return timeline(seed).find((e) => e.kind === 'fixed')?.at ?? null
}

function finding(seed: Seed, status: string): ControlFinding {
  return {
    id: seed.id,
    code: seed.code,
    title: seed.title,
    severity: seed.severity,
    status,
    first_seen: timeline(seed)[0]?.at ?? null,
    fixed_at: status === 'fixed' ? fixedAt(seed) : null,
  }
}

/** GET /api/reports/:id/controls. */
export function controlsById(id: number): ControlsView {
  const r = reportById(id)
  const ran = new Set(r.ran.map((x) => x.kind))
  const labels = new Map(r.ran.map((x) => [x.kind, x.label]))
  const end = Date.parse(r.report.finished_at ?? new Date().toISOString())
  const counted = (seed: Seed) => {
    const c = codeInfo(seed.code)
    return c && !c.same_as && c.nist.length && kindsOf(c).some((k) => ran.has(k)) ? c : null
  }
  const found = new Map<string, ControlFinding[]>()
  for (const seed of SEEDS.filter((s) => s.app === r.app.id)) {
    const status = statusOf(seed)
    const at = status === 'fixed' ? Date.parse(fixedAt(seed) ?? '') : NaN
    const inWindow = status === 'open' || (at <= end && at >= end - WINDOW_DAYS * DAY)
    const c = inWindow ? counted(seed) : null
    for (const cid of c?.nist ?? [])
      found.set(cid, [...(found.get(cid) ?? []), finding(seed, status)])
  }
  const checks = new Map<string, Set<string>>()
  const classes = new Map<string, Set<number>>()
  for (const c of ISSUE_CODES) {
    if (c.same_as || !c.nist.length) continue
    const kinds = kindsOf(c).filter((k) => ran.has(k))
    if (!kinds.length) continue
    for (const cid of c.nist) {
      checks.set(cid, new Set([...(checks.get(cid) ?? []), ...kinds]))
      classes.set(cid, new Set([...(classes.get(cid) ?? []), ...c.cwe]))
    }
  }
  const controls: ControlRow[] = [...checks.keys()].sort(byNist).flatMap((cid) => {
    const info = nistInfo(cid)
    if (!info) return []
    const hits = found.get(cid) ?? []
    const open = hits.filter((f) => f.status === 'open')
    const fixed = hits.filter((f) => f.status === 'fixed')
    return [
      {
        ...info,
        checks: [...(checks.get(cid) ?? [])]
          .map((k) => ({ kind: k, label: labels.get(k) ?? k }))
          .sort((a, b) => a.label.localeCompare(b.label)),
        open: open.length,
        fixed: fixed.length,
        cwe: [...(classes.get(cid) ?? [])]
          .sort((a, b) => a - b)
          .flatMap((n) => {
            const w = cweInfo(n)
            return w ? [{ id: w.id, name: w.name }] : []
          }),
        findings: [...open, ...fixed],
      },
    ]
  })
  return {
    title: NIST_TITLE,
    version: NIST_VERSION,
    cwe_title: CWE_TITLE,
    cwe_version: CWE_VERSION,
    window_days: WINDOW_DAYS,
    report_id: r.report.id,
    app: { name: r.app.name, host: r.app.host ?? '' },
    started_at: r.report.started_at,
    finished_at: r.report.finished_at,
    controls,
    runs: r.ran.map((x) => ({
      kind: x.kind,
      label: x.label,
      started_at: r.report.started_at,
      duration_s: x.duration_s,
      outcome: x.outcome.kind,
      note: x.note,
    })),
  }
}
