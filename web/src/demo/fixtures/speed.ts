// The demo's speed tests: each key page's mobile score per weekly report (slowly getting better),
// the lab numbers that go with it, and GET /api/apps/:id/speed. One line per page keeps the story in
// one place; the other numbers follow from the score, so the charts stay in step with it.
// Uses: api/types, demo/fixtures (findings, scan-plan, world). Used by: demo/fixtures (scores, apps,
// report-groups, compare).
import type {
  CruxMetrics,
  SpeedData,
  SpeedOpportunity,
  SpeedPage,
  SpeedRunPoint,
} from '@/api/types'
import { SEEDS, statusOf } from './findings'
import { appPlans, finishedAt, type ScanPlan } from './scan-plan'
import { API, DOCS, SHOP } from './world'

/** Mobile scores per page, r11 to r0. */
const MOBILE: Record<number, Record<string, number[]>> = {
  [SHOP]: {
    'https://shop.harborgoods.example/': [52, 54, 55, 54, 58, 60, 59, 62, 64, 63, 66, 68],
    'https://shop.harborgoods.example/products': [55, 57, 60, 59, 61, 63, 66, 65, 67, 70, 69, 71],
    'https://shop.harborgoods.example/checkout': [64, 66, 65, 68, 70, 69, 72, 74, 73, 75, 76, 77],
  },
  [DOCS]: {
    'https://docs.harborgoods.example/': [88, 90, 89, 91, 90, 92, 91, 90, 92, 93, 92, 92],
    'https://docs.harborgoods.example/guides/returns': [82, 81, 83, 84, 80, 79, 82, 83, 85, 84, 86, 86],
  },
  [API]: {
    'https://api.harborgoods.example/docs': [74, 76, 75, 78, 77, 79, 78, 80, 79, 81, 80, 81],
  },
}

/** Lighthouse's other two categories for each app, on mobile and desktop. */
export const CATEGORY_SCORES: Record<number, Record<string, [number, number]>> = {
  [SHOP]: { accessibility: [84, 86], 'best-practices': [92, 96] },
  [DOCS]: { accessibility: [96, 96], 'best-practices': [100, 96] },
  [API]: { accessibility: [91, 91], 'best-practices': [96, 96] },
}

const WEIGHT: Record<number, number> = { [SHOP]: 2_140_000, [DOCS]: 610_000, [API]: 1_020_000 }
const DEVICES = ['mobile', 'desktop'] as const

export interface Run extends SpeedRunPoint {
  page_url: string
  strategy: string
}

/** The lab numbers that go with a score, a little apart on each run so charts don't look drawn. */
function run(app: number, plan: ScanPlan, url: string, device: string, mobile: number): Run {
  const wobble = ((plan.id * 7 + url.length) % 11) - 5
  const desktop = device === 'desktop'
  const score = desktop ? Math.min(99, mobile + 21) : mobile
  const lcp = 6400 - 46 * mobile + wobble * 6
  const tbt = Math.max(40, 1050 - 9 * mobile)
  return {
    at: finishedAt(plan),
    scan_id: plan.id,
    page_url: url,
    strategy: device,
    score,
    lcp_ms: Math.round(desktop ? lcp * 0.45 : lcp),
    fcp_ms: Math.round((desktop ? lcp * 0.3 : lcp * 0.56) + wobble),
    tbt_ms: Math.round(desktop ? tbt * 0.58 : tbt),
    cls: Number((0.02 + (100 - mobile) / 900).toFixed(3)),
    si_ms: Math.round((desktop ? lcp * 0.55 : lcp * 1.12) + wobble * 3),
    total_bytes: WEIGHT[app] + wobble * 4_000,
  }
}

const indexOf = (plan: ScanPlan) => {
  const m = /^r(\d+)$/.exec(plan.key)
  return m ? 11 - Number(m[1]) : 11
}

/** Every speed run of a report, page by page, mobile first. */
export function runsOf(plan: ScanPlan): Run[] {
  if (!plan.kinds.includes('speed')) return []
  return Object.entries(MOBILE[plan.app]).flatMap(([url, scores]) =>
    DEVICES.map((d) => run(plan.app, plan, url, d, scores[indexOf(plan)])),
  )
}

/** A device's score in one report: the average of its pages. */
export function deviceScore(plan: ScanPlan, device: string): number | null {
  const vals = runsOf(plan)
    .filter((r) => r.strategy === device)
    .map((r) => r.score)
    .filter((v): v is number => v !== null)
  return vals.length ? Math.round(vals.reduce((a, b) => a + b, 0) / vals.length) : null
}

/** Real-visitor numbers exist only for the app with enough Chrome visitors. */
export const CRUX: Record<number, CruxMetrics | undefined> = {
  [SHOP]: {
    largest_contentful_paint: { percentiles: { p75: 2380 } },
    interaction_to_next_paint: { percentiles: { p75: 170 } },
    cumulative_layout_shift: { percentiles: { p75: '0.06' } },
  },
}

function opportunities(app: number, url: string): SpeedOpportunity[] {
  return SEEDS.filter((s) => s.app === app && s.location === url && statusOf(s) === 'open')
    .filter((s) => typeof s.evidence?.savings_ms === 'number')
    .map((s) => ({
      id: s.check_id.replace('speed.lh.', ''),
      title: s.title,
      savings_ms: Number(s.evidence?.savings_ms),
      display: String(s.evidence?.detail ?? ''),
    }))
    .sort((a, b) => b.savings_ms - a.savings_ms)
}

const point = ({ at, scan_id, score, lcp_ms, fcp_ms, tbt_ms, cls, si_ms, total_bytes }: Run) => ({
  at,
  scan_id,
  score,
  lcp_ms,
  fcp_ms,
  tbt_ms,
  cls,
  si_ms,
  total_bytes,
})

export function speedData(app: number): SpeedData {
  const known = MOBILE[app] ? app : SHOP
  const plans = appPlans(known).filter((p) => /^r\d+$/.test(p.key))
  const pages: SpeedPage[] = Object.keys(MOBILE[known]).map((url) => {
    const history = plans
      .flatMap(runsOf)
      .filter((r) => r.page_url === url && r.strategy === 'mobile')
    const last = history[history.length - 1]
    return {
      url,
      latest: {
        ...point(last),
        run_scores: [last.score ?? 0, (last.score ?? 0) - 1, (last.score ?? 0) + 1],
        opportunities: opportunities(known, url),
      },
      history: history.map(point),
    }
  })
  const origin = CRUX[known] ?? null
  return {
    strategy: 'mobile',
    pages,
    crux: origin ? { origin, pages: { [pages[0].url]: origin } } : null,
    skipped: null,
    errors: [],
    checked_at: pages[0].latest?.at ?? null,
  }
}
