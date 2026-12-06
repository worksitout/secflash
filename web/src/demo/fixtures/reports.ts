// One demo report, built the way api/app/services/reports.py builds it: what ran shapes it, open
// issues are as they are now, and an older report keeps the scores it had when it closed. A re-check
// or a one-subgroup check gets the compact report, and every report has its built-in summary.
// Uses: api/report, lib/issueCodes, demo/fixtures (apps, findings, report-groups, report-meta,
// report-rows, report-summary, scan-plan, scans, scores). Used by: demo/routes.
import type { ChangeItem, ReportData } from '@/api/report'
import { OWASP_CATEGORIES, OWASP_TITLE, codeInfo } from '@/lib/issueCodes'
import { COMMIT_CODE_LABEL } from '@/lib/scanFilters'
import { appOut, appSummary } from './apps'
import { openFindings, SEEDS, seedById, statusOf, timeline, toFinding } from './findings'
import { buildGroups, uniqueGroupRows } from './report-groups'
import {
  ATTACK_CHECKS,
  CHECK_LABEL,
  GROUP_KEYS,
  type GroupKey,
  groupSources,
  REPORT_GROUPS,
  SOURCES,
} from './report-meta'
import { makeRows, rowKey, rowOut } from './report-rows'
import { buildSummary } from './report-summary'
import { finishedAt, type ScanPlan, startedAt } from './scan-plan'
import { isLatest, latestPlan, planById, previousPlan, scanSeconds, toScan } from './scans'
import { planScores } from './scores'
import type { Seed } from './seed'
import { appBase } from './world'

const KIND_LABEL = { full: 'Full report', custom: 'Custom report', recheck: 'Re-check' }
const STARTED_BY = { schedule: 'Schedule', commit: 'New commit', manual: 'You', recheck: 'You' }

const code = (id: number) => `SF-R-${String(id).padStart(4, '0')}`

/** What changed between two reports, one line per kind of finding. */
function changes(plan: ScanPlan, prev: ScanPlan) {
  const lo = finishedAt(prev)
  const hi = finishedAt(plan)
  const lines = (kinds: string[]): ChangeItem[] => {
    const out = new Map<string, ChangeItem>()
    for (const s of SEEDS) {
      if (s.app !== plan.app) continue
      if (!timeline(s).some((e) => kinds.includes(e.kind) && e.at > lo && e.at <= hi)) continue
      const info = codeInfo(s.code)
      if (!info || info.same_as) continue
      const open = statusOf(s) === 'open'
      const key = rowKey(s.code, s.check_id)
      if (!out.has(key)) out.set(key, { code: s.code, title: s.title, finding_id: s.id, key, open })
    }
    return [...out.values()]
  }
  const came_back = lines(['came_back'])
  const back = new Set(came_back.map((c) => c.key))
  return {
    since_scan_id: prev.id,
    since: lo,
    fixed: lines(['fixed']),
    new: lines(['first_seen']).filter((c) => !back.has(c.key)),
    came_back,
  }
}

function owasp(open: ReturnType<typeof openFindings>) {
  const counts = new Map<string, number>()
  for (const f of open) for (const id of f.owasp) counts.set(id, (counts.get(id) ?? 0) + 1)
  return {
    title: OWASP_TITLE,
    categories: OWASP_CATEGORIES.filter((c) => counts.get(c.id)).map((c) => ({
      id: c.id,
      name: c.name,
      url: c.url,
      count: counts.get(c.id) ?? 0,
    })),
  }
}

function notCheckedGroups(plan: ScanPlan, shown: string[]) {
  return REPORT_GROUPS.filter((g) => !shown.includes(g.key)).map((g) => ({
    key: g.key,
    name: g.name,
    kinds: groupSources(g.key as GroupKey).filter(
      (k) =>
        !ATTACK_CHECKS.includes(k) &&
        k !== 're_static' &&
        k !== 'js_checks' &&
        (k !== 'code_scan' || appBase(plan.app).repo),
    ),
  }))
}

function ranLines(plan: ScanPlan): ReportData['ran'] {
  return plan.kinds.map((kind) => {
    const planned = plan.outcomes?.[kind]
    const outcome = planned
      ? { ...planned, action: { label: 'Run again', rerun: kind } }
      : { kind: 'done' as const, label: 'Done', note: '', progress: '', action: null }
    return {
      kind,
      label: CHECK_LABEL[kind] ?? kind,
      attack: ATTACK_CHECKS.includes(kind),
      duration_s: scanSeconds(kind),
      note: planned ? planned.progress : kind === 'speed' ? 'Mobile and desktop' : '',
      outcome,
    }
  })
}

const isCompact = (plan: ScanPlan) => {
  if (plan.kind === 'recheck') return true
  const covers = Object.values(SOURCES).flatMap((g) =>
    Object.values(g).filter((sources) => sources.includes(plan.kinds[0])),
  )
  return plan.kinds.length === 1 && covers.length <= 1
}

export function buildReport(plan: ScanPlan): ReportData {
  const open = SEEDS.filter((s) => s.app === plan.app && statusOf(s) === 'open')
  const rows = makeRows(open)
  const prev = previousPlan(plan)
  const groups = buildGroups({ plan, rows }, prev)
  const all = uniqueGroupRows(groups)
  const severity = {
    critical: all.filter((r) => r.severity === 'critical').length,
    medium: all.filter((r) => r.severity === 'medium').length,
    info: all.filter((r) => r.severity === 'info').length,
  }
  const compact = isCompact(plan)
  const stored = planScores(plan)
  const before = prev ? planScores(prev) : null
  const start = startedAt(plan)
  const end = finishedAt(plan)
  const fixedHere = SEEDS.filter(
    (s) =>
      s.app === plan.app &&
      timeline(s).some((e) => e.kind === 'fixed' && e.at >= start && e.at <= end),
  )
  let title = 'Report'
  let compactRows: ReportData['compact_rows'] = []
  if (plan.kind === 'recheck') {
    const seed: Seed | undefined = plan.recheckOf ? seedById(plan.recheckOf) : undefined
    if (seed) {
      title = statusOf(seed) === 'fixed' ? 'Re-check: fixed' : 'Re-check: still open'
      compactRows = makeRows([seed]).map((r) => rowOut(r, start, end))
    }
  } else if (compact) {
    title = `Single check: ${CHECK_LABEL[plan.kinds[0]] ?? 'one check'}`
    compactRows = all
  }
  const commitCode = toScan(plan).commit_code_scan
  const full = latestPlan(plan.app)
  if (commitCode) title = COMMIT_CODE_LABEL
  const draft: Omit<ReportData, 'summary'> = {
    scan: toScan(plan),
    app: appOut(plan.app),
    owasp: owasp(openFindings(plan.app)),
    scores: { ...appSummary(plan.app).scores },
    checks: {},
    fix_first: all
      .filter((r) => r.severity !== 'info')
      .sort((a, b) => b.points - a.points || a.code.localeCompare(b.code))
      .slice(0, 3),
    open: openFindings(plan.app),
    fixed_in_scan: fixedHere.map(toFinding),
    is_latest: isLatest(plan),
    report: {
      id: code(plan.id),
      title,
      mode: compact ? 'compact' : 'full',
      kind_label: commitCode ? COMMIT_CODE_LABEL : KIND_LABEL[plan.kind],
      commit_code_scan: commitCode,
      // The app's newest weekly report had every group.
      other_groups: commitCode ? { id: full.id, finished_at: finishedAt(full) } : null,
      started_at: start,
      finished_at: end,
      duration_s: plan.minutes * 60,
      checks_count: plan.kinds.length,
      started_by: STARTED_BY[plan.trigger],
      attack: plan.kinds.some((k) => ATTACK_CHECKS.includes(k)),
      generated_at: new Date().toISOString(),
      version: '0.9',
    },
    previous: prev
      ? { id: prev.id, finished_at: finishedAt(prev), overall: planScores(prev).overall }
      : null,
    overall: {
      score: stored.overall,
      delta:
        stored.overall !== null && before?.overall != null ? stored.overall - before.overall : null,
      groups_counted: Object.keys(stored.groups).length,
      groups_total: GROUP_KEYS.length,
    },
    severity,
    host_block: null,
    groups,
    not_checked: notCheckedGroups(
      plan,
      groups.map((g) => g.key),
    ),
    compact_rows: compactRows,
    changes: prev ? changes(plan, prev) : null,
    parent_compare: null,
    ran: ranLines(plan),
    codes_help: REPORT_GROUPS.map((g) => ({
      name: g.name,
      code: g.code,
      subgroups: g.subgroups.map((s) => ({ number: s.number, name: s.name })),
    })),

  }
  return {
    ...draft,
    summary: buildSummary(draft, plan.kind === 'recheck' ? compactRows : all),
  }
}

const cache = new Map<number, ReportData>()

/** GET /api/reports/:id. An id that isn't in the demo gets the newest Harbor Shop report. */
export function reportById(id: number): ReportData {
  const plan = planById(id) ?? latestPlan(1)
  const hit = cache.get(plan.id) ?? buildReport(plan)
  cache.set(plan.id, hit)
  return hit
}
