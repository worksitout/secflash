// The demo's app timeline, built from the same made-up history as the rest: scores from the
// reports, pushes from the reports a commit started, three of the shop's reports shown as started
// by a deploy, issues from the findings' own events, outages from the uptime days, and a few
// changes the hourly look would have noticed on the shop.
// Uses: api/hooks-timeline (type), demo/fixtures (apps, findings, scan-plan, scores, time, world).
// Used by: demo/routes.
import type { Timeline } from '@/api/hooks-timeline'
import { OUTAGES } from './apps'
import { SEEDS, timeline } from './findings'
import { appPlans, finishedAt, startedAt } from './scan-plan'
import { planScores } from './scores'
import { ago, daysAgo } from './time'
import { SHOP } from './world'

const KIND: Record<string, 'opened' | 'fixed'> = {
  first_seen: 'opened',
  came_back: 'opened',
  fixed: 'fixed',
}

/** The shop's weekly reports that a deploy came just before, so the Deploys view has deploys with
 *  a score before and after them. */
const DEPLOYED = ['r1', 'r3', 'r8']

/** [days ago, part, severity, title], for the shop. */
const CHANGES: [number, string, string, string][] = [
  [26, 'certificate', 'info', 'Certificate replaced, covering other names'],
  [13.9, 'scripts', 'medium', 'New third-party script from a known host'],
  [6.9, 'headers', 'medium', 'Security header removed: Content-Security-Policy'],
  [6.85, 'scripts', 'info', "The app's own scripts changed: 2 files"],
  [2.5, 'dns', 'info', 'DNS TXT records changed'],
]

export function timelineOf(id: number, days: number): Timeline {
  const since = daysAgo(days)
  const inside = (at: string) => at >= since
  const plans = appPlans(id)
  const scored = plans
    .filter((p) => p.kinds.length > 1)
    .map((p) => ({ scan_id: p.id, at: finishedAt(p), overall: planScores(p).overall }))
    .filter((p): p is { scan_id: number; at: string; overall: number } => p.overall !== null)
    .sort((a, b) => a.at.localeCompare(b.at))
  const before = scored.filter((p) => !inside(p.at)).slice(-1)
  return {
    days,
    since,
    until: ago(0),
    scores: [...before, ...scored.filter((p) => inside(p.at))],
    deploys: plans
      .filter((p) => inside(startedAt(p)))
      .flatMap((p): Timeline['deploys'] =>
        p.trigger === 'commit'
          ? [{ scan_id: p.id, at: startedAt(p), kind: 'push' }]
          : id === SHOP && DEPLOYED.includes(p.key)
            ? [{ scan_id: p.id, at: startedAt(p), kind: 'deploy' }]
            : [],
      )
      .sort((a, b) => a.at.localeCompare(b.at)),
    changes: (id === SHOP ? CHANGES : [])
      .filter(([back]) => back <= days)
      .map(([back, part, severity, title], i) => ({
        id: i + 1,
        at: daysAgo(back),
        part,
        severity,
        title,
      })),
    issues: SEEDS.filter((s) => s.app === id)
      .flatMap((s) =>
        timeline(s)
          .filter((e) => e.kind in KIND && inside(e.at))
          .map((e) => ({
            finding_id: s.id,
            at: e.at,
            kind: KIND[e.kind],
            severity: s.severity,
            title: s.title,
            code: s.code,
          })),
      )
      .sort((a, b) => a.at.localeCompare(b.at)),
    outages: Object.entries(OUTAGES[id] ?? {})
      .filter(([back]) => Number(back) < days)
      .map(([back, minutes]) => {
        const start = Date.parse(daysAgo(Number(back)))
        return {
          start: new Date(start).toISOString(),
          end: new Date(start + minutes * 60_000).toISOString(),
          ongoing: false,
        }
      })
      .sort((a, b) => a.start.localeCompare(b.start)),
    changes_checked: true,
    uptime_checked: true,
    cut: [],
  }
}
