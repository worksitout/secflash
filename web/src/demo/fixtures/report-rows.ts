// Report rows: open findings folded into one row per kind of finding, written the way
// api/app/services/report_rows.py writes them, with the code's real text from lib/issueCodes.
// Uses: api/report, lib/issueCodes, report/flowFormat, demo/fixtures (findings, report-meta, seed).
// Used by: demo/fixtures (report-groups, reports).
import type { Row } from '@/api/report'
import { flowText } from '@/components/report/flowFormat'
import { codeInfo, type IssueCode } from '@/lib/issueCodes'
import { timeline, toFinding } from './findings'
import { findingPoints } from './report-meta'
import type { Seed } from './seed'

const SOURCE_LABEL: Record<string, string> = {
  headers: 'Headers check',
  tls: 'TLS check',
  email_dns: 'Email DNS check',
  page_visit: 'Page visit',
  js_checks: 'JavaScript checks',
  exposed: 'Exposed files',
  code_scan: 'Code scan',
  attack_surface: 'Attack surface',
  lookalike: 'Look-alike domains',
  re_static: 'RE static',
  re_probe: 'RE probe',
  waf_present: 'Web firewall check',
  cors: 'CORS check',
  dns_hygiene: 'DNS hygiene check',
  admin_panels: 'Admin panels check',
  api_test: 'API test (Schemathesis)',
  kev_check: 'Known-exploited holes',
}
const ZAP_CONFIDENCE: Record<string, string> = { 1: 'Low', 2: 'Medium', 3: 'High', 4: 'Confirmed' }
/** Evidence the row shows elsewhere, or that is internal. */
const HIDDEN = ['devices', 'per_device', 'strategy', 'possible', 'plugin_id', 'confidence', 'scan_type']
/** Codes that keep one row per check_id, because they cover different things. */
const CATCH_ALL = ['SF-SEC-403', 'SF-SEC-681', 'SF-SEC-702', 'SF-SEC-703']
const RANK: Record<string, number> = { critical: 3, medium: 2, info: 1 }

export interface RowParts {
  code: IssueCode
  findings: Seed[]
  also: string[]
  alsoIds: number[]
}

const devicesOf = (s: Seed) => {
  const list = s.evidence?.devices
  return Array.isArray(list) ? list.map(String) : []
}

const epssOf = (s: Seed) => {
  const v = s.evidence?.epss_percent
  return typeof v === 'number' ? v : -1
}

function sourceLabel(s: Seed): string {
  if (s.source === 'zap') {
    const active = s.evidence?.scan_type === 'active'
    const rule = String(s.evidence?.plugin_id ?? s.check_id.replace('zap.', ''))
    return `ZAP ${active ? 'active' : 'passive'} · rule ${rule}`
  }
  if (s.source === 'speed') return `PageSpeed Insights · ${devicesOf(s).join(' and ')}`
  return SOURCE_LABEL[s.source] ?? s.source
}

/** The key a row jumps by: its code, or code and check under a catch-all. */
export const rowKey = (code: string, check_id: string) =>
  CATCH_ALL.includes(code) ? `${code}:${check_id}` : code

const keyOf = (r: RowParts) => rowKey(r.code.code, lead(r).check_id)

/** The row's worst finding: the likeliest attack first among equals. */
export function lead(r: RowParts): Seed {
  return [...r.findings].sort(
    (a, b) => RANK[b.severity] - RANK[a.severity] || epssOf(b) - epssOf(a) || a.id - b.id,
  )[0]
}

export const rowEpss = (r: RowParts) => Math.max(...r.findings.map(epssOf))

export const rowPoints = (r: RowParts) => {
  const points = r.findings.map((s) => findingPoints(r.code.group, s.check_id, s.severity))
  return r.code.group === 'exposure'
    ? Math.max(...points)
    : points.reduce((a, b) => a + b, 0)
}

/** One row per code (or per check_id under a catch-all); a ZAP repeat of one of our own checks
 * joins that check's row as "also found by". */
export function makeRows(seeds: Seed[]): RowParts[] {
  const rows = new Map<string, RowParts>()
  const dupes: [IssueCode, Seed][] = []
  for (const s of seeds) {
    const code = codeInfo(s.code)
    if (!code) continue
    if (code.same_as) {
      dupes.push([code, s])
      continue
    }
    const key = rowKey(code.code, s.check_id)
    const row = rows.get(key) ?? { code, findings: [], also: [], alsoIds: [] }
    row.findings.push(s)
    rows.set(key, row)
  }
  for (const [code, s] of dupes) {
    const target = rows.get(code.same_as)
    if (target) {
      target.also.push(`Also found by ${sourceLabel(s).replace(/ (passive|active)/, '')}`)
      target.alsoIds.push(s.id)
    } else rows.set(code.code, { code, findings: [s], also: [], alsoIds: [] })
  }
  return [...rows.values()]
}

const shownLocation = (location: string) => location.replace(/#(?:zap-\d+|load)$/, '')

const scalar = (v: unknown) => (typeof v === 'string' ? v : JSON.stringify(v))

function evidenceText(s: Seed): string {
  const ev = s.evidence ?? {}
  if (s.source === 'zap') {
    const urls = Array.isArray(ev.urls) ? (ev.urls as Record<string, unknown>[]) : []
    const lines = urls.flatMap((u) => {
      const head = [String(u.method ?? 'GET'), String(u.url ?? '')]
      if (u.param) head.push(`param=${String(u.param)}`)
      return u.evidence ? [head.join('  '), `  ${String(u.evidence)}`] : [head.join('  ')]
    })
    return lines.join('\n') || shownLocation(s.location)
  }
  return Object.entries(ev)
    .filter(([k, v]) => !HIDDEN.includes(k) && v !== null && v !== '')
    .map(([k, v]) => (k === 'flows' ? flowText(ev) : `${k}: ${scalar(v)}`))
    .join('\n')
}

/** The row as the report shows it. A finding that first appeared in this report is marked new. */
export function rowOut(r: RowParts, start: string | null, end: string | null): Row {
  const main = lead(r)
  const code = r.code
  const firsts = r.findings.map((s) => timeline(s)[0].at).sort()
  const locations = [...new Set(r.findings.map((s) => shownLocation(s.location)))]
  const where = locations.length > 1 ? `${locations[0]} · ${locations.length} places` : locations[0]
  const evidence = evidenceText(main)
  const devices = ['mobile', 'desktop'].filter((d) =>
    r.findings.some((s) => s.source === 'speed' && devicesOf(s).includes(d)),
  )
  const preset = code.why
    ? {
        why: code.why,
        steps: code.steps,
        snippet: code.snippet,
        examples: code.examples,
        false_alarm: code.false_alarm,
        refs: code.refs,
      }
    : null
  return {
    ...toFinding(main),
    key: keyOf(r),
    code: code.code,
    code_name: code.name,
    owasp: code.owasp,
    cwe: code.cwe,
    nist: code.nist,
    group: code.group,
    subgroup: code.subgroup,
    where,
    locations,
    count: r.findings.length,
    finding_ids: r.findings.map((s) => s.id),
    also_ids: r.alsoIds,
    source_label: sourceLabel(main),
    zap_confidence:
      main.source === 'zap' ? (ZAP_CONFIDENCE[String(main.evidence?.confidence)] ?? null) : null,
    possible: Boolean(main.evidence?.possible),
    also_found_by: r.also,
    first_seen: firsts[0],
    is_new: Boolean(start && firsts.some((at) => at >= start && (!end || at <= end))),
    found: main.summary || main.title,
    evidence_text:
      locations.length > 1 ? [locations.join('\n'), evidence].filter(Boolean).join('\n\n') : evidence,
    text: preset ? 'preset' : main.fix ? 'check' : 'none',
    preset,
    devices,
    points: rowPoints(r),
    recheckable: true,
  }
}
