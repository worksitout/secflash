// Open issues over a range, in numbers and words: the count for all severities or one, and the
// short line beside the Open issues chart ("open now, 1 fewer than 30 days ago"). The comparison is
// with the first report in the range; when that report came well after the range began, the line
// names its day instead ("2 more than on 9 Nov"), so it never claims a count nobody took.
// Uses: api/types. Used by: components/TrendCharts, pages/app/TrendsSection (and its test).
import type { OpenPoint } from '@/api/types'

/** Which open issues the line counts: all of them, or one severity. */
export type OpenPick = 'all' | 'critical' | 'medium' | 'info'

const DAY = 86_400_000

export const openCount = (p: OpenPoint, pick: OpenPick) =>
  pick === 'all' ? p.critical + p.medium + p.info : p[pick]

/** The count after the last report and the line beside it, or null with no point. */
export function openNow(
  points: OpenPoint[],
  pick: OpenPick,
  days: number,
  now = Date.now(),
): { count: number; line: string } | null {
  if (points.length === 0) return null
  const first = points[0]
  const last = points[points.length - 1]
  const count = openCount(last, pick)
  const lead = pick === 'all' ? 'open now' : `${pick} open now`
  if (points.length < 2) return { count, line: lead }
  const diff = count - openCount(first, pick)
  // The first report counts as the range's start when it came within two days of it.
  const when =
    Date.parse(first.at) <= now - (days - 2) * DAY
      ? `${days} days ago`
      : `on ${new Date(first.at).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })}`
  const change =
    diff === 0 ? `same as ${when}` : `${Math.abs(diff)} ${diff > 0 ? 'more' : 'fewer'} than ${when}`
  return { count, line: `${lead}, ${change}` }
}
