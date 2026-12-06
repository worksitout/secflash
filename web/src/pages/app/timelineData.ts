// The app timeline's maths, pure and tested: where a moment sits on the axis (a percentage of the
// range), events gathered by the day they happened on, the date ticks, where each line's label goes
// so no two labels overlap, and what happened in the 24 hours after a deploy.
// Uses: api/hooks-timeline (types). Used by: AppTimeline, TimelineChart, TimelineDetail,
// timelineWords (and their tests).
import type { Timeline } from '@/api/hooks-timeline'

export type ScorePoint = Timeline['scores'][number]
export type DeployMark = Timeline['deploys'][number]
export type ChangeMark = Timeline['changes'][number]
export type IssueMark = Timeline['issues'][number]
export type Outage = Timeline['outages'][number]

export const DAY = 86_400_000

export interface Range {
  since: number
  until: number
}

export const rangeOf = (t: Pick<Timeline, 'since' | 'until'>): Range => ({
  since: Date.parse(t.since),
  until: Date.parse(t.until),
})

/** Where a moment sits on the axis, 0 to 100. Moments outside the range sit on its edge. */
export function xOf(at: string | number, range: Range): number {
  const ms = typeof at === 'number' ? at : Date.parse(at)
  const share = (ms - range.since) / (range.until - range.since)
  return Math.min(100, Math.max(0, share * 100))
}

/** "9 Nov", in the reader's own order. */
export const dayWords = (at: string | number) =>
  new Date(at).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })

/** The local calendar day of a moment, as a key ("2026-11-09"). */
const dayKey = (at: string) => new Date(at).toLocaleDateString('en-CA')

export interface DayGroup<T> {
  /** The local day, "2026-11-09". */
  day: string
  /** Where the day's line sits: its first event, in percent. */
  x: number
  items: T[]
}

/** Events in time order, gathered by the local day they happened on: one line per day. */
export function byDay<T extends { at: string }>(marks: T[], range: Range): DayGroup<T>[] {
  const out: DayGroup<T>[] = []
  for (const mark of [...marks].sort((a, b) => a.at.localeCompare(b.at))) {
    const day = dayKey(mark.at)
    const last = out[out.length - 1]
    if (last && last.day === day) last.items.push(mark)
    else out.push({ day, x: xOf(mark.at, range), items: [mark] })
  }
  return out
}

export interface Tick {
  x: number
  label: string
}

const TICK_EVERY: Record<number, number> = { 7: 1, 30: 5, 90: 15 }

/** Date labels along the axis, counted back from the right edge. */
export function ticks(range: Range, days: number): Tick[] {
  const step = TICK_EVERY[days] ?? Math.max(1, Math.round(days / 6))
  const out: Tick[] = []
  for (let back = 0; back <= days; back += step) {
    const at = range.until - back * DAY
    out.unshift({ x: xOf(at, range), label: dayWords(at) })
  }
  return out
}

/** The width a label takes, in px at 12px: a little more than the average character, so the
 *  estimate errs towards keeping labels apart. */
export const labelWidth = (text: string) => Math.ceil(text.length * 7.2) + 2

export interface Placed {
  /** Index of the line in the list given. */
  index: number
  /** 0 is the top row, 1 the one under it. */
  row: number
  /** Where the text starts and ends, and which side of the line it sits on. */
  from: number
  to: number
  anchor: 'start' | 'end'
}

/** Labels for lines at `x` (px, ascending), each beside its line in the first of `rows` rows where
 *  it touches no other label and no other line runs through it (so a label never sits between
 *  two lines and can't be read as the wrong one's). It goes on the line's right, or on its left
 *  when the right runs past `right` or is taken. A label that fits nowhere is left out: its line
 *  still says what it is on hover and to a screen reader. */
export function placeLabels(
  lines: { x: number; text: string }[],
  right: number,
  rows = 2,
  gap = 10,
): Placed[] {
  const taken: [number, number][][] = Array.from({ length: rows }, () => [])
  const out: Placed[] = []
  lines.forEach(({ x, text }, index) => {
    const w = labelWidth(text)
    const sides = (['start', 'end'] as const).map((anchor) => {
      const from = anchor === 'start' ? x + 5 : x - 5 - w
      return { anchor, from, to: from + w }
    })
    for (const { anchor, from, to } of sides) {
      const crossed = lines.some((o, j) => j !== index && o.x > from - 4 && o.x < to + 4)
      if (from < 0 || to > right || crossed) continue
      const row = taken.findIndex((spans) =>
        spans.every(([a, b]) => to + gap <= a || from >= b + gap),
      )
      if (row === -1) continue
      taken[row].push([from, to])
      out.push({ index, row, from, to, anchor })
      return
    }
  })
  return out
}

/** The 24 hours after a deploy, as a stretch of the axis. */
export function dayAfter(deploy: DeployMark, range: Range): { x: number; width: number } {
  const x = xOf(deploy.at, range)
  return { x, width: xOf(Date.parse(deploy.at) + DAY, range) - x }
}

export interface Aftermath {
  changes: ChangeMark[]
  issues: IssueMark[]
  outages: Outage[]
  /** The score going into the deploy and the last one within the 24 hours, when both exist. */
  score: { before: number; after: number } | null
}

/** What happened from a deploy until 24 hours after it. */
export function aftermath(deploy: DeployMark, t: Timeline): Aftermath {
  const from = Date.parse(deploy.at)
  const to = from + DAY
  const inside = (at: string) => Date.parse(at) >= from && Date.parse(at) < to
  const before = t.scores.filter((p) => Date.parse(p.at) < from).pop()
  const after = t.scores.filter((p) => inside(p.at)).pop()
  return {
    changes: t.changes.filter((c) => inside(c.at)),
    issues: t.issues.filter((i) => inside(i.at)),
    outages: t.outages.filter((o) => Date.parse(o.start) < to && Date.parse(o.end) > from),
    score: before && after ? { before: before.overall, after: after.overall } : null,
  }
}

/** "3 h 20 min", "18 min" or "under a minute". */
export function lasted(outage: Outage): string {
  const minutes = Math.round((Date.parse(outage.end) - Date.parse(outage.start)) / 60_000)
  if (minutes < 1) return 'under a minute'
  const h = Math.floor(minutes / 60)
  const m = minutes % 60
  return [h ? `${h} h` : '', m ? `${m} min` : ''].filter(Boolean).join(' ')
}
