// The demo's findings: every seed turned into the API's shape, with its timeline, its status now,
// the state it was in when any report ran, and the Issues list with the filters the pages send.
// Lists are most severe first and most confident within a severity, and take the confidence filter.
// Uses: api/types, lib/issueCodes, lib/confidence, demo/fixtures (scan-plan, seeds-*, team, world,
// confidence). Used by: demo/fixtures
// (scores, reports, apps, monitoring, alerts), demo/routes.
import type { Finding, FindingDetail } from '@/api/types'
import { byIssueOrder } from '@/lib/confidence'
import { codeInfo } from '@/lib/issueCodes'
import { demoConfidence } from './confidence'
import { finishedAt, planOf, type ScanPlan } from './scan-plan'
import type { Seed } from './seed'
import { API_SEEDS } from './seeds-api'
import { DOCS_SEEDS } from './seeds-docs'
import { SHOP_SEEDS } from './seeds-shop'
import { nameOf, WORKED } from './team'
import { appBase, appName } from './world'

export const SEEDS: Seed[] = [...SHOP_SEEDS, ...DOCS_SEEDS, ...API_SEEDS]

type Event = FindingDetail['timeline'][number]

/** One minute before its scan ended, so an event always falls inside the report that saw it. */
function eventAt(seed: Seed, key: string) {
  const plan = planOf(seed.app, key)
  return new Date(Date.parse(finishedAt(plan)) - 60_000).toISOString()
}

/** A finding's timeline, oldest first. */
export function timeline(seed: Seed): Event[] {
  const at = (key: string) => eventAt(seed, key)
  const plain = (kind: string, when: string): Event => ({ kind, at: when, text: '', user_name: '' })
  const out: Event[] = [plain('first_seen', at(seed.first))]
  if (seed.fixed) out.push(plain('fixed', at(seed.fixed)))
  if (seed.back) out.push(plain('came_back', at(seed.back)))
  if (seed.marked)
    out.push(
      plain(seed.marked.status === 'ignored' ? 'ignored' : 'marked_expected', at(seed.marked.at)),
    )
  for (const [i, n] of (worked(seed)?.notes ?? []).entries())
    out.push({
      kind: 'note',
      at: new Date(
        Date.parse(finishedAt(planOf(seed.app, 'r0'))) - n.hours * 3_600_000,
      ).toISOString(),
      note_id: seed.id * 10 + i,
      text: n.text,
      user_id: n.by,
      user_name: nameOf(n.by),
    })
  return out.sort((a, b) => a.at.localeCompare(b.at))
}

/** The first few open issues are the ones the demo's team works (see team.ts). */
function worked(seed: Seed) {
  const open = SEEDS.filter((s) => !s.marked && !(s.fixed && !s.back))
  return WORKED[open.findIndex((s) => s.id === seed.id)]
}

export function statusOf(seed: Seed): string {
  if (seed.marked) return seed.marked.status
  if (seed.fixed && !seed.back) return 'fixed'
  return 'open'
}

/** Whether the finding counted as open once this report had finished. */
export function openAt(seed: Seed, plan: ScanPlan): boolean {
  const end = finishedAt(plan)
  let open = false
  for (const e of timeline(seed)) {
    if (e.at > end) break
    open = e.kind === 'first_seen' || e.kind === 'came_back'
  }
  return open
}

const lastSeen = (seed: Seed) => {
  const events = timeline(seed)
  if (statusOf(seed) === 'fixed') return events[events.length - 1].at
  return finishedAt(planOf(seed.app, 'r0'))
}

const stillScanned = (seed: Seed) => (statusOf(seed) === 'fixed' ? null : planOf(seed.app, 'r0').id)

export function toFinding(seed: Seed): Finding {
  const events = timeline(seed)
  const fixed = events.filter((e) => e.kind === 'fixed').at(-1)
  const info = codeInfo(seed.code)
  return {
    id: seed.id,
    app_id: seed.app,
    app_name: appName(seed.app),
    scan_id: stillScanned(seed) ?? planOf(seed.app, seed.fixed ?? seed.first).id,
    source: seed.source,
    check_id: seed.check_id,
    category: seed.category,
    severity: seed.severity,
    title: seed.title,
    location: seed.location,
    summary: seed.summary,
    evidence: seed.evidence ?? {},
    fix: seed.fix ?? info?.steps.join('\n') ?? '',
    status: statusOf(seed),
    ignored_reason: seed.marked?.reason ?? '',
    first_seen: events[0].at,
    last_seen: lastSeen(seed),
    fixed_at: statusOf(seed) === 'fixed' ? (fixed?.at ?? null) : null,
    manual_fixed: false,
    assignee_id: worked(seed)?.assignee ?? null,
    assignee_name: nameOf(worked(seed)?.assignee ?? 0),
    snoozed_until: null,
    snooze_reason: '',
    ...demoConfidence(seed.check_id, seed.evidence),
    github_issue: null,
    tracker_issue: null,
    code: seed.code,
    owasp: info?.owasp ?? [],
    cwe: info?.cwe ?? [],
    nist: info?.nist ?? [],
  }
}

export const seedById = (id: number) => SEEDS.find((s) => s.id === id)

export function issueDetail(id: number): FindingDetail {
  const seed = seedById(id) ?? SEEDS[0]
  return { ...toFinding(seed), timeline: timeline(seed) }
}

const SORTS: Record<string, (a: Finding, b: Finding) => number> = {
  worst: (a, b) => byIssueOrder(a, b) || a.id - b.id,
  newest: (a, b) => b.first_seen.localeCompare(a.first_seen),
  oldest: (a, b) => a.first_seen.localeCompare(b.first_seen),
  app: (a, b) =>
    (a.app_name ?? '').localeCompare(b.app_name ?? '') || byIssueOrder(a, b) || a.id - b.id,
}

export const allFindings = () => SEEDS.map(toFinding)

export const openFindings = (app?: number) =>
  allFindings()
    .filter((f) => f.status === 'open' && (app === undefined || f.app_id === app))
    .sort(SORTS.worst)

const inProject = (f: Finding, project: string | null) =>
  !project || String(appBase(f.app_id).project_id) === project

/** GET /api/issues: every filter but severity sets the per-severity counts, as the API does. */
export function issuePage(q: URLSearchParams) {
  const list = (name: string) => q.getAll(name)
  const statuses = list('status').length ? list('status') : ['open']
  const text = (q.get('q') ?? '').trim().toLowerCase()
  const hours = Number(q.get('within_hours') ?? 0)
  const since = hours ? new Date(Date.now() - hours * 3_600_000).toISOString() : ''
  const base = allFindings().filter((f) => {
    if (!statuses.includes(f.status)) return false
    if (q.get('app_id') && String(f.app_id) !== q.get('app_id')) return false
    if (list('id').length && !list('id').includes(String(f.id))) return false
    if (!inProject(f, q.get('project_id'))) return false
    if (list('category').length && !list('category').includes(f.category)) return false
    if (list('source').length && !list('source').includes(f.source)) return false
    if (list('check').length && !list('check').some((c) => f.check_id.startsWith(c))) return false
    if (q.get('assignee') === 'none' && f.assignee_id != null) return false
    if (q.get('assignee') && q.get('assignee') !== 'none') {
      const who = q.get('assignee') === 'me' ? '1' : q.get('assignee')
      if (String(f.assignee_id) !== who) return false
    }
    if (list('owasp').length && !list('owasp').some((o) => f.owasp.includes(o))) return false
    if (list('confidence').length && !list('confidence').includes(f.confidence)) return false
    if (text && !`${f.title} ${f.location}`.toLowerCase().includes(text)) return false
    return f.first_seen >= since
  })
  const by_severity: Record<string, number> = {}
  for (const f of base) by_severity[f.severity] = (by_severity[f.severity] ?? 0) + 1
  const sevs = list('severity')
  const hits = base
    .filter((f) => !sevs.length || sevs.includes(f.severity))
    .sort(SORTS[q.get('sort') ?? 'worst'] ?? SORTS.worst)
  const offset = Number(q.get('offset') ?? 0)
  const limit = Number(q.get('limit') ?? 100)
  return { items: hits.slice(offset, offset + limit), total: hits.length, by_severity }
}
