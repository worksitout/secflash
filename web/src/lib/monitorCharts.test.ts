// Tests for Monitoring's chart numbers: the buckets cover the whole range so a chart and its list
// always agree, an open threat counts until it's fixed, medians skip empty periods, and the ranked
// lists sort biggest first.
// Uses: vitest, lib/monitorCharts, lib/monitorFilters. Used by: `pnpm test`.
import {
  SEVERITY_KEYS,
  activePoints,
  countByBucket,
  issuesPerRepo,
  medianFixDays,
  medianOf,
  openOverTime,
  pushTimeline,
  timeBuckets,
} from './monitorCharts'
import { filterRows, DEFAULT_MONITOR_FILTERS as DEFAULTS } from './monitorFilters'

const NOW = Date.parse('2026-11-06T12:30:00Z')
const hoursAgo = (h: number) => new Date(NOW - h * 3600_000).toISOString()
const daysAgo = (d: number) => hoursAgo(d * 24)
const source = { type: 'repo', name: 'me/shop', project: 'Storefront' }
const row = (at: string, severity = 'medium') => ({ at, severity, title: 't', source })

describe('timeBuckets', () => {
  it('has one bucket per hour or per day, in order', () => {
    expect(timeBuckets('24h', NOW)).toHaveLength(24)
    expect(timeBuckets('7d', NOW)).toHaveLength(7)
    const month = timeBuckets('30d', NOW)
    expect(month).toHaveLength(30)
    expect(month[0].start).toBeLessThan(month[29].start)
  })

  it('counts every row the filters keep, so chart and list agree', () => {
    const rows = [0, 1, 23.9, 24, 100, 167.9].map((h) => row(hoursAgo(h)))
    const kept = filterRows(rows, DEFAULTS, NOW)
    const data = countByBucket(kept, timeBuckets('7d', NOW), (r) => r.severity, SEVERITY_KEYS)
    expect(data.reduce((sum, p) => sum + Number(p.medium), 0)).toBe(kept.length)
    expect(kept).toHaveLength(6)
  })
})

describe('countByBucket', () => {
  it('splits by key and can add a weight', () => {
    const rows = [
      { ...row(hoursAgo(1), 'critical'), n: 5 },
      { ...row(hoursAgo(1), 'critical'), n: 2 },
    ]
    const buckets = timeBuckets('24h', NOW)
    const data = countByBucket(rows, buckets, (r) => r.severity, SEVERITY_KEYS, (r) => r.n)
    expect(data.reduce((sum, p) => sum + Number(p.critical), 0)).toBe(7)
    expect(activePoints(data, SEVERITY_KEYS)).toBe(1)
  })
})

describe('openOverTime', () => {
  it('counts a threat from when it opened until it was fixed', () => {
    const rows = [
      { ...row(daysAgo(5), 'critical') },
      { ...row(daysAgo(4), 'critical'), fixedAt: daysAgo(2) },
    ]
    const data = openOverTime(rows, timeBuckets('7d', NOW))
    expect(data.map((p) => p.critical)).toEqual([0, 1, 2, 2, 1, 1, 1])
  })
})

describe('medianFixDays', () => {
  it('finds the middle value', () => {
    expect(medianOf([1, 9, 3])).toBe(3)
    expect(medianOf([1, 2, 3, 4])).toBe(2.5)
  })

  it('gives one point per period with a fix, none for empty periods', () => {
    const rows = [
      { ...row(daysAgo(8)), fixedAt: daysAgo(5.75) },
      { ...row(daysAgo(9)), fixedAt: daysAgo(5.25) },
      { ...row(daysAgo(3)), fixedAt: daysAgo(2.5) },
      row(daysAgo(1)),
    ]
    const points = medianFixDays(rows, '7d', NOW)
    expect(points.map((p) => p.days)).toEqual([3, 0.5])
  })

  it('counts a fix on the line between two periods once', () => {
    const rows = [{ ...row(daysAgo(8)), fixedAt: daysAgo(6) }]
    expect(medianFixDays(rows, '7d', NOW)).toHaveLength(1)
  })
})

describe('ranked lists', () => {
  it('counts issues per repo, biggest first', () => {
    const other = { ...source, name: 'me/blog' }
    const rows = [row(hoursAgo(1)), { ...row(hoursAgo(2)), source: other }, row(hoursAgo(3))]
    expect(issuesPerRepo(rows)).toEqual([
      { label: 'me/shop', issues: 2 },
      { label: 'me/blog', issues: 1 },
    ])
  })
})

describe('pushTimeline', () => {
  it('gives one point per push, oldest first, split by severity', () => {
    const rows = [
      { ...row(hoursAgo(1), 'critical'), commit: 'aaa' },
      { ...row(hoursAgo(5), 'medium'), commit: 'bbb' },
      { ...row(hoursAgo(5), 'info'), commit: 'bbb' },
    ]
    expect(pushTimeline(rows)).toEqual([
      { label: 'bbb', critical: 0, medium: 1, info: 1 },
      { label: 'aaa', critical: 1, medium: 0, info: 0 },
    ])
  })
})
