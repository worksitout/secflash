// The numbers behind Monitoring's charts, as pure functions over the rows the filters kept, so a
// chart can't disagree with the list under it. Buckets roll back from now, which makes them cover
// exactly the time range: an hour each for 24 hours, a day each for 7 and 30 days.
// Uses: lib/monitorFilters. Used by: pages/monitoring (the pages and charts), its tests.
import { rangeHours } from './monitorFilters'

const HOUR_MS = 3_600_000
const DAY_MS = 24 * HOUR_MS

export const SEVERITY_KEYS = ['critical', 'medium', 'info']

export interface Bucket {
  start: number
  end: number
  label: string
}

export type ChartPoint = { label: string } & Record<string, number | string>

const hourLabel = (t: number) =>
  new Date(t).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
const dayLabel = (t: number) =>
  new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short' })

function rolling(count: number, step: number, now: number, label: (t: number) => string): Bucket[] {
  return Array.from({ length: count }, (_, i) => {
    const end = now - (count - 1 - i) * step
    return { start: end - step, end, label: label(end) }
  })
}

export function timeBuckets(time: string, now = Date.now()): Bucket[] {
  return time === '24h'
    ? rolling(24, HOUR_MS, now, hourLabel)
    : rolling(rangeHours(time) / 24, DAY_MS, now, dayLabel)
}

const empty = (b: Bucket, keys: string[]): ChartPoint => ({
  label: b.label,
  ...Object.fromEntries(keys.map((k) => [k, 0])),
})

/** Rows per bucket, split by `keyOf`; `weight` counts a row as more than one (attempts). */
export function countByBucket<T extends { at: string }>(
  rows: T[],
  buckets: Bucket[],
  keyOf: (row: T) => string,
  keys: string[],
  weight: (row: T) => number = () => 1,
): ChartPoint[] {
  const points = buckets.map((b) => empty(b, keys))
  for (const row of rows) {
    const t = Date.parse(row.at)
    const key = keyOf(row)
    const i = buckets.findIndex((b) => t >= b.start && t <= b.end)
    if (i >= 0 && keys.includes(key)) points[i][key] = Number(points[i][key]) + weight(row)
  }
  return points
}

/** How many points hold anything: a chart needs at least two to say more than a number would. */
export function activePoints(data: ChartPoint[], keys: string[]): number {
  return data.filter((p) => keys.some((k) => Number(p[k]) > 0)).length
}

/** Threats open at the end of each bucket, by severity. */
export function openOverTime<T extends { at: string; severity: string; fixedAt?: string }>(
  rows: T[],
  buckets: Bucket[],
): ChartPoint[] {
  return buckets.map((b) => {
    const point = empty(b, SEVERITY_KEYS)
    for (const r of rows) {
      const open = Date.parse(r.at) <= b.end && (!r.fixedAt || Date.parse(r.fixedAt) > b.end)
      if (open) point[r.severity] = Number(point[r.severity] ?? 0) + 1
    }
    return point
  })
}

export function medianOf(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b)
  const mid = Math.floor(sorted.length / 2)
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2
}

const oneDecimal = (n: number) => Math.round(n * 10) / 10

/** Days to fix, one value per fix. */
export function fixDays<T extends { at: string; fixedAt?: string }>(rows: T[]): number[] {
  return rows.flatMap((r) =>
    r.fixedAt ? [(Date.parse(r.fixedAt) - Date.parse(r.at)) / DAY_MS] : [],
  )
}

/** Median days to fix per period, with a point only where something was fixed. */
export function medianFixDays<T extends { at: string; fixedAt?: string }>(
  rows: T[],
  time: string,
  now = Date.now(),
): { label: string; days: number }[] {
  const buckets = time === '30d' ? rolling(5, 6 * DAY_MS, now, dayLabel) : timeBuckets(time, now)
  return buckets.flatMap((b) => {
    const inBucket = rows.filter((r) => {
      const t = r.fixedAt ? Date.parse(r.fixedAt) : NaN
      // Open at the start, so a fix right on the line between two periods counts once.
      return t > b.start && t <= b.end
    })
    const values = fixDays(inBucket)
    return values.length ? [{ label: b.label, days: oneDecimal(medianOf(values)) }] : []
  })
}

/** Issues each repo added, biggest first. */
export function issuesPerRepo<T extends { source: { name: string } }>(rows: T[]) {
  const totals = new Map<string, number>()
  for (const r of rows) totals.set(r.source.name, (totals.get(r.source.name) ?? 0) + 1)
  return [...totals.entries()]
    .map(([label, issues]) => ({ label, issues }))
    .sort((a, b) => b.issues - a.issues)
}

/** One point per push, oldest first, labelled with the short commit. */
export function pushTimeline<T extends { at: string; severity: string; commit?: string }>(
  rows: T[],
): ChartPoint[] {
  const sorted = [...rows].sort((a, b) => Date.parse(a.at) - Date.parse(b.at))
  const pushes = new Map<string, ChartPoint>()
  for (const r of sorted) {
    const label = r.commit ?? ''
    const point: ChartPoint =
      pushes.get(label) ?? ({ label, critical: 0, medium: 0, info: 0 } as ChartPoint)
    point[r.severity] = Number(point[r.severity]) + 1
    pushes.set(label, point)
  }
  return [...pushes.values()]
}
