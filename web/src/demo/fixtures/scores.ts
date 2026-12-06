// Scores, worked out the way core/scoring.py does from what was open when each report ran, so a
// report's score, the trends and the Overview tiles always agree with the issues shown.
// Uses: demo/fixtures (findings, report-meta, scan-plan, speed). Used by: demo/fixtures (scans,
// reports, apps, compare).
import { openAt, SEEDS } from './findings'
import { GROUP_KEYS, type GroupKey, groupSources, PENALTY, RE_WEIGHTS, SOURCES } from './report-meta'
import type { ScanPlan } from './scan-plan'
import { deviceScore } from './speed'

const SECURITY_CATEGORIES = ['security', 'scripts', 'privacy']

const openSeeds = (plan: ScanPlan) => SEEDS.filter((s) => s.app === plan.app && openAt(s, plan))

function reScore(seeds: ReturnType<typeof openSeeds>) {
  const worst = new Map<string, number>()
  for (const s of seeds) {
    const weight = RE_WEIGHTS[s.check_id]
    if (weight) worst.set(s.check_id, Math.max(worst.get(s.check_id) ?? 0, weight))
  }
  return Math.max(0, 100 - [...worst.values()].reduce((a, b) => a + b, 0))
}

function areaScore(seeds: ReturnType<typeof openSeeds>, categories: string[]) {
  const lost = seeds
    .filter((s) => categories.includes(s.category))
    .reduce((n, s) => n + PENALTY[s.severity], 0)
  return Math.max(0, 100 - lost)
}

const ran = (plan: ScanPlan, sources: string[]) => plan.kinds.some((k) => sources.includes(k))

/** One group's score in a report; null when none of its checks ran. */
function groupScore(group: GroupKey, plan: ScanPlan): number | null {
  const seeds = openSeeds(plan)
  if (group === 'email')
    return ran(plan, SOURCES.email[100]) ? areaScore(seeds, ['email']) : null
  if (!ran(plan, groupSources(group))) return null
  if (group === 'speed') return deviceScore(plan, 'mobile')
  if (group === 'exposure') return reScore(seeds)
  return areaScore(seeds, SECURITY_CATEGORIES)
}

export const average = (vals: (number | null)[]) => {
  const have = vals.filter((v): v is number => v !== null)
  return have.length ? Math.round(have.reduce((a, b) => a + b, 0) / have.length) : null
}

export interface PlanScores {
  groups: Partial<Record<GroupKey, number | null>>
  overall: number | null
  open_counts: { critical: number; medium: number; info: number }
}

/** What a report kept when it closed: the same as scan.summary in the API. */
export function planScores(plan: ScanPlan): PlanScores {
  const groups: PlanScores['groups'] = {}
  for (const g of GROUP_KEYS) {
    const score = groupScore(g, plan)
    if (score !== null) groups[g] = score
  }
  const open_counts = { critical: 0, medium: 0, info: 0 }
  for (const s of openSeeds(plan)) open_counts[s.severity] += 1
  return { groups, overall: average(Object.values(groups)), open_counts }
}
