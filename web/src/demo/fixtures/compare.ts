// Comparing two demo reports of one app, like api/app/services/report_compare.py: each issue's state
// at the end of each report is replayed from its timeline, so the buckets match the issue pages.
// Uses: api/hooks-compare, lib/issueCodes, demo/fixtures (findings, report-meta, scan-plan, scans,
// scores, speed, world). Used by: demo/routes.
import type { Bucket, CompareIssue, CompareSide, ReportCompare } from '@/api/hooks-compare'
import type { Sev } from '@/api/report'
import { codeInfo } from '@/lib/issueCodes'
import { openAt, SEEDS, statusOf, timeline } from './findings'
import { CHECK_LABEL, type GroupKey, groupSources, REPORT_GROUPS } from './report-meta'
import { finishedAt, type ScanPlan, startedAt } from './scan-plan'
import { latestPlan, planById, previousPlan } from './scans'
import { planScores } from './scores'
import { runsOf } from './speed'
import { appBase } from './world'
import type { Seed } from './seed'

const KIND = { full: 'Full report', custom: 'Custom report', recheck: 'Re-check' }

function side(p: ScanPlan): CompareSide {
  return {
    scan_id: p.id,
    report_id: `SF-R-${String(p.id).padStart(4, '0')}`,
    kind_label: KIND[p.kind],
    started_at: startedAt(p),
    finished_at: finishedAt(p),
    scores_kept: true,
  }
}

const delta = (a: number | null | undefined, b: number | null | undefined) =>
  typeof a === 'number' && typeof b === 'number' ? b - a : null

const sourceOf = (s: Seed) => (s.source === 'zap' ? ['zap_baseline', 'zap_full'] : [s.source])

const looked = (s: Seed, p: ScanPlan) => sourceOf(s).some((k) => p.kinds.includes(k))

function bucketOf(s: Seed, before: ScanPlan, after: ScanPlan): Bucket | null {
  const a = openAt(s, before)
  const b = openAt(s, after)
  if (a && b) return 'still_open'
  if (a) return statusOf(s) === 'ignored' || statusOf(s) === 'expected' ? 'ignored' : 'fixed'
  if (!b) return null
  return timeline(s)[0].at < finishedAt(before) ? 'came_back' : 'new'
}

const line = (s: Seed): CompareIssue => ({
  finding_id: s.id,
  code: s.code,
  check_id: s.check_id,
  title: s.title,
  severity: s.severity,
  location: s.location,
  status_now: statusOf(s),
})

function issues(before: ScanPlan, after: ScanPlan) {
  const lists: Record<Bucket, CompareIssue[]> = {
    new: [],
    came_back: [],
    fixed: [],
    ignored: [],
    still_open: [],
  }
  let skipped = 0
  for (const s of SEEDS) {
    if (s.app !== after.app || codeInfo(s.code)?.same_as) continue
    if (!looked(s, before) || !looked(s, after)) {
      if (statusOf(s) === 'open') skipped += 1
      continue
    }
    const bucket = bucketOf(s, before, after)
    if (bucket) lists[bucket].push(line(s))
  }
  const count = (rows: CompareIssue[]) => {
    const of = (sev: Sev) => rows.filter((r) => r.severity === sev).length
    return {
      critical: of('critical'),
      medium: of('medium'),
      info: of('info'),
      total: rows.length,
    }
  }
  const counts = {
    new: count(lists.new),
    came_back: count(lists.came_back),
    fixed: count(lists.fixed),
    ignored: count(lists.ignored),
    still_open: count(lists.still_open),
  }
  return { issues: { ...lists, counts }, skipped }
}

function speed(before: ScanPlan, after: ScanPlan): ReportCompare['speed'] {
  const key = (r: { page_url: string; strategy: string }) => `${r.page_url}|${r.strategy}`
  const older = new Map(runsOf(before).map((r) => [key(r), r]))
  const metrics = ({ score, lcp_ms, fcp_ms, tbt_ms, cls, si_ms, total_bytes }: ReturnType<typeof runsOf>[number]) => ({
    score,
    lcp_ms,
    fcp_ms,
    tbt_ms,
    cls,
    si_ms,
    total_bytes,
  })
  const pages = runsOf(after).flatMap((r) => {
    const old = older.get(key(r))
    return old
      ? [{ page_url: r.page_url, device: r.strategy, before: metrics(old), after: metrics(r) }]
      : []
  })
  return { pages, only_before: [], only_after: [] }
}

export function compareReports(id: number, other: number): ReportCompare {
  const one = planById(id) ?? latestPlan(1)
  const two = planById(other)
  const pair = two && two.app === one.app ? two : (previousPlan(one) ?? one)
  const [before, after] = one.id < pair.id ? [one, pair] : [pair, one]
  const a = planScores(before)
  const b = planScores(after)
  const found = issues(before, after)
  const label = (k: string) => CHECK_LABEL[k] ?? k
  const groups = REPORT_GROUPS.map((g) => {
    const key = g.key as GroupKey
    const feeds = groupSources(key)
    const same =
      feeds.filter((k) => before.kinds.includes(k)).join() ===
      feeds.filter((k) => after.kinds.includes(k)).join()
    return {
      key,
      code: g.code,
      name: g.name,
      before: a.groups[key] ?? null,
      after: b.groups[key] ?? null,
      delta: delta(a.groups[key], b.groups[key]),
      same_checks: same,
    }
  })
  const app = appBase(after.app)
  return {
    app: { id: app.id, name: app.name, url: app.url ?? '' },
    before: side(before),
    after: side(after),
    scores: {
      overall: { before: a.overall, after: b.overall, delta: delta(a.overall, b.overall) },
      groups,
    },
    issues: found.issues,
    speed: speed(before, after),
    checks: {
      both: before.kinds.filter((k) => after.kinds.includes(k)).map(label).sort(),
      only_before: before.kinds.filter((k) => !after.kinds.includes(k)).map(label).sort(),
      only_after: after.kinds.filter((k) => !before.kinds.includes(k)).map(label).sort(),
      issues_not_compared: found.skipped,
    },
    listed_max: 200,
  }
}
