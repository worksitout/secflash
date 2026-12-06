// The demo's reports as the API lists them: GET /api/scans with its filters, one scan with its
// checks, and which report came before which.
// Uses: api/types, demo/fixtures (report-meta, scan-plan, scores, world). Used by: demo/fixtures
// (apps, reports, compare, events), demo/routes.
import type { Scan, ScanDetail } from '@/api/types'
import { CHECK_LABEL, CHECK_SECONDS } from './report-meta'
import { finishedAt, planOf, SCAN_PLANS, type ScanPlan, startedAt } from './scan-plan'
import { planScores } from './scores'
import { appBase, appName } from './world'

export const planById = (id: number) => SCAN_PLANS.find((s) => s.id === id)

/** The app's newest report; what an unknown report id falls back to. */
export const latestPlan = (app: number) => planOf(app, 'r0')

export function toScan(plan: ScanPlan): Scan {
  const scores = planScores(plan)
  return {
    id: plan.id,
    app_id: plan.app,
    app_name: appName(plan.app),
    kind: plan.kind,
    trigger: plan.trigger,
    commit_code_scan:
      plan.trigger === 'commit' && plan.kinds.length === 1 && plan.kinds[0] === 'code_scan',
    started_by: plan.trigger === 'manual' ? 1 : null,
    status: 'done',
    progress: '',
    error: '',
    summary: {
      report_scores: { groups: scores.groups, overall: scores.overall },
      open_counts: scores.open_counts,
      ...(plan.recheckOf ? { finding_id: plan.recheckOf } : {}),
    },
    created_at: startedAt(plan),
    started_at: startedAt(plan),
    finished_at: finishedAt(plan),
    queue_position: null,
    eta_seconds: null,
  }
}

export function scanDetail(id: number): ScanDetail {
  const plan = planById(id) ?? latestPlan(1)
  return {
    ...toScan(plan),
    jobs: plan.kinds.map((kind) => ({
      kind,
      label: CHECK_LABEL[kind] ?? kind,
      status: 'done',
      attempts: 1,
      last_error: '',
      created_at: startedAt(plan),
      started_at: startedAt(plan),
      finished_at: finishedAt(plan),
    })),
  }
}

/** The report before this one on the same app, re-checks left out. A full report skips the
 * single-check ones between it and the last full one, so its changes compare like with like. */
export function previousPlan(plan: ScanPlan): ScanPlan | null {
  const older = SCAN_PLANS.filter(
    (s) =>
      s.app === plan.app &&
      s.kind !== 'recheck' &&
      s.id < plan.id &&
      (plan.kinds.length === 1 || s.kinds.length > 1),
  )
  return older[older.length - 1] ?? null
}

export const isLatest = (plan: ScanPlan) =>
  !SCAN_PLANS.some((s) => s.app === plan.app && s.id > plan.id)

/** GET /api/scans. Newest first. */
export function scanList(q: URLSearchParams): Scan[] {
  const statuses = q.getAll('status')
  const triggers = q.getAll('trigger')
  const check = q.get('check')
  const hours = Number(q.get('within_hours') ?? 0)
  const hits = SCAN_PLANS.filter((s) => {
    if (q.get('app_id') && String(s.app) !== q.get('app_id')) return false
    if (q.get('project_id') && String(appBase(s.app).project_id) !== q.get('project_id'))
      return false
    if (statuses.length && !statuses.includes('done')) return false
    if (triggers.length && !triggers.includes(s.trigger)) return false
    if (check && !s.kinds.includes(check)) return false
    const commits = q.get('commit_code')
    if (commits !== null && String(toScan(s).commit_code_scan) !== commits) return false
    return !hours || s.hours <= hours
  }).reverse()
  const offset = Number(q.get('offset') ?? 0)
  const limit = Number(q.get('limit') ?? 50)
  return hits.slice(offset, offset + limit).map(toScan)
}

export const scanSeconds = (kind: string) => CHECK_SECONDS[kind] ?? 10
