// Turns the feed of what changed (GET /api/monitoring/feed) into Monitoring's rows: Changes lists
// every issue that appeared, was fixed or came back, what the hourly look saw change on the app
// itself (source "drift": no issue behind it, an old and a new value instead), per app, and what a
// hosting check saw change in an account (source "hosting", per provider); Repo updates
// lists what a push left open and is still open, per repo, so a repo's first scan or a weekly report
// doesn't count as a push and an issue fixed since doesn't linger. A pull request review
// (GET /api/monitoring/reviews) is a row of its repo too: what the change added, or that the review
// couldn't run.
// Uses: api/hooks-monitoring (type), pages/monitoring/types. Used by: pages/monitoring, its tests.
import type { FeedRow, ReviewRow } from '@/api/hooks-monitoring'
import type { Severity } from '@/api/types'
import type { MonitorRow } from '@/pages/monitoring/types'

/** The most the feed sends, newest first (MAX_ROWS in api/app/services/monitoring_feed.py). It
 * doesn't say when it cut the list, so a full list means older rows may be missing. */
export const FEED_MAX = 500

export const CHANGE_LABEL: Record<string, string> = {
  new: 'New',
  fixed: 'Fixed',
  came_back: 'Came back',
  changed: 'Changed',
}

const ISSUE = 'issue'
const HOSTING = 'hosting'

/** How a review ended, in a word or two: the row's chip. */
export function reviewOutcome(r: ReviewRow): string {
  if (r.status === 'failed') return 'Couldn’t run'
  if (r.status !== 'done') return 'Running'
  return r.verdict === 'fail' ? 'Failed' : 'Passed'
}

/** One row per pull request: its newest review. A review that couldn't run counts as medium, so
 * it shows under Flagged instead of reading as a clean one. */
export function reviewRows(reviews: ReviewRow[]): MonitorRow[] {
  return reviews.map((r) => {
    const packages = [...r.added, ...r.changed, ...r.removed]
    return {
      id: `review-${r.id}`,
      severity: (r.status === 'failed' ? 'medium' : r.severity) as Severity,
      title: `Pull request #${r.number}: ${r.title}`,
      at: r.at,
      kind: reviewOutcome(r),
      source: { type: 'repo', name: r.repo, project: r.project },
      commit: r.commit,
      detail: `Commit ${r.commit}`,
      packages: packages.length > 0,
      review: r,
      words: [
        ...r.items.flatMap((i) => [i.code, i.title, i.file]),
        ...packages.map((p) => p.name),
      ].join(' '),
    }
  })
}

function base(f: FeedRow): Omit<MonitorRow, 'source'> {
  const finding = f.finding_id ?? undefined
  return {
    id: String(f.id),
    severity: f.severity as Severity,
    title: f.title,
    at: f.at,
    tag: f.code || undefined,
    href: `/issues/${finding}`,
    issueId: finding,
    // The API won't mark uptime issues as expected.
    findingId: f.code.startsWith('SF-UPT-') ? undefined : finding,
    status: f.status,
    words: f.code,
  }
}

/** A setting that changed, on the app itself or in a hosting account: its ids are apart from the
 * issues' and from the other source's, and the search box reads the values too. */
function settingRow(f: FeedRow): Omit<MonitorRow, 'source'> {
  return {
    id: `${f.source}-${f.id}`,
    severity: f.severity as Severity,
    title: f.title,
    at: f.at,
    change: { old: f.old_value, new: f.new_value },
    words: `${f.old_value} ${f.new_value}`,
  }
}

export function changeRows(feed: FeedRow[]): MonitorRow[] {
  return feed.map((f) => ({
    ...(f.source === ISSUE ? base(f) : settingRow(f)),
    kind: CHANGE_LABEL[f.change],
    // A hosting row belongs to an account, named after its provider, and to no project.
    source: { type: f.source === HOSTING ? 'cloud' : 'app', name: f.app_name, project: f.project },
  }))
}

export function repoRows(feed: FeedRow[]): MonitorRow[] {
  return feed
    .filter((f) => f.push && f.repo && f.change !== 'fixed' && f.status === 'open')
    .map((f) => ({
      ...base(f),
      source: { type: 'repo', name: f.repo, project: f.project },
      commit: f.commit || undefined,
      detail: f.commit ? `Commit ${f.commit}` : undefined,
      packages: f.package,
    }))
}
