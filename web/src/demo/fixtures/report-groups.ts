// The report's four groups for one demo report: a group shows when one of its checks ran, a subgroup
// when one of its own checks ran, and the rest are listed as not checked with why. The same logic
// as api/app/services/report_groups.py, cut down to what the demo's checks can produce.
// Uses: api/report, demo/fixtures (app-results, passed-data, report-meta,
// report-rows, scan-plan, scores, speed, world). Used by: demo/fixtures/reports.
import type { Device, NotChecked, Outcome, ReportGroup, Row, Sub, TestedPage } from '@/api/report'
import { HOST_FACTS, SBOM_COUNTS } from './app-results'
import { PASSED } from './passed-data'
import {
  BLURB,
  GROUP_KEYS,
  type GroupKey,
  groupSources,
  HOW,
  REPORT_GROUPS,
  SOURCES,
} from './report-meta'
import { lead, rowEpss, rowOut, rowPoints, type RowParts } from './report-rows'
import { finishedAt, type ScanPlan, startedAt } from './scan-plan'
import { planScores } from './scores'
import { CATEGORY_SCORES, CRUX, deviceScore, runsOf } from './speed'
import { appBase } from './world'

const DEVICE_LABEL: Record<string, string> = { mobile: 'Mobile', desktop: 'Desktop' }
const SPEED_CATEGORY: Record<number, string> = {
  200: 'accessibility',
  300: 'best-practices',
}
const FACTS_SUBGROUP = 300
const CODE_SUBGROUP = 700
const CRUX_SUBGROUP = 400
const GROUP_CODE: Record<GroupKey, string> = { security: 'SEC', exposure: 'EXP', speed: 'SPD', email: 'EML' }
/** Real Lighthouse audits a page usually passes, per category. */
const LIGHTHOUSE_PASSES: Record<number, string[]> = {
  100: ['Avoid enormous network payloads', 'Avoid multiple page redirects', 'Enable text compression'],
  200: ['Document has a <title> element', '<html> element has a [lang] attribute', 'Links have a discernible name'],
  300: ['Uses HTTPS', 'Avoids deprecated APIs', 'Page has the HTML doctype', 'Charset declaration is present'],
}
const LAB = [
  ['lcp_ms', 2500, 'Largest contentful paint'],
  ['tbt_ms', 200, 'Total blocking time'],
  ['cls', 0.1, 'Cumulative layout shift'],
] as const

export interface Ctx {
  plan: ScanPlan
  rows: RowParts[]
}

const outcomeOf = (plan: ScanPlan, kind: string): Outcome | null => {
  const o = plan.outcomes?.[kind]
  return o ? { ...o, action: { label: 'Run again', rerun: kind } } : null
}

function passes(ctx: Ctx, g: GroupKey, number: number, open: Set<string>): string[] {
  const prefix = `SF-${GROUP_CODE[g]}-`
  const finished = ctx.plan.kinds.filter((k) => !ctx.plan.outcomes?.[k])
  return PASSED.filter(([code, sources]) => {
    if (!code.startsWith(prefix) || open.has(code)) return false
    const n = Number(code.slice(prefix.length))
    return Math.floor(n / 100) * 100 === number && sources.some((s) => finished.includes(s))
  }).map(([, , text]) => text)
}

function labPasses(ctx: Ctx, device: string): string[] {
  const runs = runsOf(ctx.plan).filter((r) => r.strategy === device)
  return LAB.flatMap(([key, good, name]) => {
    const worst = Math.max(...runs.map((r) => Number(r[key] ?? 0)))
    if (worst > good) return []
    const text = key === 'cls' ? worst.toFixed(2) : key === 'lcp_ms' ? `${(worst / 1000).toFixed(1)} s` : `${worst} ms`
    return [`${name} ${text}`]
  })
}

function cruxPasses(app: number): string[] {
  const crux = CRUX[app]
  if (!crux) return []
  const line = (key: string, name: string, show: (v: number) => string) =>
    `Real visitors: ${name} ${show(Number(crux[key].percentiles?.p75))} (p75)`
  return [
    line('largest_contentful_paint', 'LCP', (v) => `${(v / 1000).toFixed(1)} s`),
    line('interaction_to_next_paint', 'INP', (v) => `${v} ms`),
    line('cumulative_layout_shift', 'CLS', (v) => v.toFixed(2)),
  ]
}

function rowsFor(ctx: Ctx, g: GroupKey, number: number, device: string | null): RowParts[] {
  return ctx.rows
    .filter((r) => r.code.group === g && r.code.subgroup === number)
    .filter((r) => {
      if (!device) return true
      const seen = lead(r).evidence?.devices
      return !Array.isArray(seen) || seen.includes(device)
    })
    .sort((a, b) => {
      const rank = (r: RowParts) => ({ critical: 3, medium: 2, info: 1 })[lead(r).severity]
      return (
        rank(b) - rank(a) ||
        rowEpss(b) - rowEpss(a) ||
        rowPoints(b) - rowPoints(a) ||
        a.code.code.localeCompare(b.code.code)
      )
    })
}

function lighthouse(ctx: Ctx, number: number, device: string): number | null {
  if (number === 100) return deviceScore(ctx.plan, device)
  const scores = CATEGORY_SCORES[ctx.plan.app][SPEED_CATEGORY[number]]
  return scores ? scores[device === 'mobile' ? 0 : 1] : null
}

function subOut(ctx: Ctx, g: GroupKey, number: number, name: string, device: string | null): Sub {
  const { plan } = ctx
  const sources = SOURCES[g][number].filter((k) => plan.kinds.includes(k))
  const rows = rowsFor(ctx, g, number, device)
  const open = new Set(rows.map((r) => r.code.code))
  const speedPart = g === 'speed' && device !== null && number < 500
  let passed = passes(ctx, g, number, open)
  if (speedPart) {
    const lab = number === 100 ? labPasses(ctx, device) : []
    passed = [...lab, ...(LIGHTHOUSE_PASSES[number] ?? []), ...(number === 100 ? passed : [])]
  }
  if (speedPart && number === CRUX_SUBGROUP) passed = cruxPasses(plan.app)
  const facts = g === 'security' && number === FACTS_SUBGROUP ? HOST_FACTS[plan.app] : []
  const noCrux = speedPart && number === CRUX_SUBGROUP && !CRUX[plan.app]
  const outcome = sources.map((k) => outcomeOf(plan, k)).find(Boolean) ?? null
  let empty: string | null = null
  if (noCrux)
    empty = `Not enough Chrome visitors on ${device} yet. Google needs a few hundred visits a month before it shares real-visitor numbers.`
  else if (!rows.length && !passed.length && !outcome && !facts.length) empty = 'Nothing found.'
  const counts = SBOM_COUNTS[plan.app]
  const sbom = g === 'security' && number === CODE_SUBGROUP && counts ? counts : null
  return {
    number,
    name,
    range: `SF-${GROUP_CODE[g]}-${String(number).padStart(3, '0')}–${number + 99}`,
    lighthouse: speedPart && number < CRUX_SUBGROUP ? lighthouse(ctx, number, device) : null,
    note: g === 'speed' && number === 500 ? 'Same for both devices' : null,
    ran: sources.length > 0,
    outcome,
    rows: rows.map((r) => rowOut(r, startedAt(plan), finishedAt(plan))),
    passed,
    facts,
    sbom,
    empty,
  }
}

function skipReason(ctx: Ctx, g: GroupKey, number: number, name: string): NotChecked {
  const app = appBase(ctx.plan.app)
  if (g === 'security' && number === CODE_SUBGROUP && !app.repo)
    return {
      name,
      reason: 'no repo connected',
      action: { label: 'Connect a repo', to: `/apps/${app.id}/settings` },
    }
  return { name, reason: 'not picked in this report' }
}

const uniqueRows = (subs: Sub[]) => {
  const keys = new Map<string, string>()
  for (const s of subs) for (const r of s.rows) keys.set(r.key, r.severity)
  return keys
}

/** Every group that ran in this report, with the scores it kept and the change from `prev`. */
export function buildGroups(ctx: Ctx, prev: ScanPlan | null): ReportGroup[] {
  const stored = planScores(ctx.plan).groups
  const before = prev ? planScores(prev).groups : {}
  const out: ReportGroup[] = []
  for (const g of GROUP_KEYS) {
    const meta = REPORT_GROUPS.find((c) => c.key === g)
    if (!meta) continue
    const ran = meta.subgroups.filter((s) =>
      SOURCES[g][s.number]?.some((k) => ctx.plan.kinds.includes(k)),
    )
    if (!ran.length) continue
    const skipped = meta.subgroups.filter((s) => !ran.includes(s) && s.number > 0)
    const group: Pick<ReportGroup, 'subgroups' | 'devices' | 'shared' | 'pages'> = {}
    let subs: Sub[]
    if (g === 'speed') {
      const devices: Device[] = ['mobile', 'desktop'].map((key) => ({
        key,
        label: DEVICE_LABEL[key],
        score: deviceScore(ctx.plan, key),
        subgroups: ran
          .filter((s) => s.number < 500)
          .map((s) => subOut(ctx, g, s.number, s.name, key)),
      }))
      group.devices = devices
      group.shared = ran
        .filter((s) => s.number >= 500)
        .map((s) => subOut(ctx, g, s.number, s.name, null))
      group.pages = testedPages(ctx.plan)
      subs = [...devices.flatMap((d) => d.subgroups), ...group.shared]
    } else {
      group.subgroups = ran.map((s) => subOut(ctx, g, s.number, s.name, null))
      subs = group.subgroups
    }
    const keys = uniqueRows(subs)
    const count = (sev: string) => [...keys.values()].filter((v) => v === sev).length
    const passed = new Set(subs.flatMap((s) => s.passed)).size
    const outcomes = subs.flatMap((s) => (s.outcome ? [s.outcome] : []))
    const score = stored[g] ?? null
    const was = before[g]
    // Every demo check ran, so each score rests on all of the group's checks in the report.
    const mine = groupSources(g).filter((k) => ctx.plan.kinds.includes(k)).length
    out.push({
      key: g,
      code: meta.code,
      name: meta.name,
      blurb: BLURB[g],
      how: HOW[g],
      not_checked: skipped.map((s) => skipReason(ctx, g, s.number, s.name)),
      ...group,
      score,
      basis: { ran: mine, of: mine, carried: true },
      no_score: null,
      delta: score !== null && typeof was === 'number' ? score - was : null,
      counts: { critical: count('critical'), medium: count('medium'), info: count('info') },
      passed_count: passed,
      clean: keys.size === 0 && outcomes.length === 0 && passed > 0,
      outcome: outcomes[0] ?? null,
    })
  }
  return out
}

function testedPages(plan: ScanPlan): TestedPage[] {
  const pages = new Map<string, Record<string, number | null>>()
  for (const r of runsOf(plan)) {
    pages.set(r.page_url, { ...pages.get(r.page_url), [r.strategy]: r.score })
  }
  return [...pages].map(([url, scores]) => ({ url, scores }))
}

/** Every row of the groups once (both Speed devices hold the same row). */
export function uniqueGroupRows(groups: ReportGroup[]): Row[] {
  const out = new Map<string, Row>()
  for (const g of groups) {
    const subs = [
      ...(g.devices ?? []).flatMap((d) => d.subgroups),
      ...(g.subgroups ?? []),
      ...(g.shared ?? []),
    ]
    for (const s of subs) for (const r of s.rows) if (!out.has(r.key)) out.set(r.key, r)
  }
  return [...out.values()]
}
