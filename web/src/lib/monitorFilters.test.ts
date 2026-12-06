// Tests for the Monitoring filters: URL round trip, defaults kept out of the URL, bad values dropped,
// a filter a page doesn't show never applies there, picks add up across source kinds, an open threat
// survives the time range, and links keep the filters but not the tab.
// Uses: vitest, lib/monitorFilters. Used by: `pnpm test`.
import {
  DEFAULT_MONITOR_FILTERS as DEFAULTS,
  type FilterableRow,
  carryFilters,
  clearedMonitorFilters,
  filterRows,
  isMonitorFiltered,
  monitorSearch,
  pageFilters,
  readMonitorFilters,
  writeMonitorFilters,
} from './monitorFilters'

const NOW = Date.parse('2026-11-06T12:00:00Z')
const hoursAgo = (h: number) => new Date(NOW - h * 3600_000).toISOString()
const row = (over: Partial<FilterableRow> = {}): FilterableRow => ({
  severity: 'medium',
  title: 'A row',
  source: { type: 'app', name: 'shop.example', project: 'Storefront' },
  at: hoursAgo(1),
  ...over,
})

describe('URL', () => {
  it('reads what it writes', () => {
    const f = { ...DEFAULTS, app: 'shop.example', severity: 'critical', time: '30d', q: 'ssh' }
    expect(readMonitorFilters(writeMonitorFilters(f))).toEqual(f)
  })

  it('keeps defaults out of the URL, and keeps the tab', () => {
    expect(writeMonitorFilters(DEFAULTS).toString()).toBe('')
    expect(writeMonitorFilters(DEFAULTS, 'server').toString()).toBe('tab=server')
  })

  it('drops an unknown severity and time', () => {
    const f = readMonitorFilters(new URLSearchParams('severity=ok&time=1y'))
    expect(f.severity).toBe('')
    expect(f.time).toBe(DEFAULTS.time)
  })
})

describe('filtered state', () => {
  it('is off by default and on for any filter, and Clear goes back', () => {
    expect(isMonitorFiltered(DEFAULTS)).toBe(false)
    expect(isMonitorFiltered({ ...DEFAULTS, time: '30d' })).toBe(true)
    expect(clearedMonitorFilters()).toEqual(DEFAULTS)
  })

  it("blanks the dropdowns a page doesn't show, so they can't hide rows there", () => {
    const f = { ...DEFAULTS, repo: 'me/shop', app: 'shop.example' }
    expect(pageFilters(f, ['app'])).toEqual({ ...DEFAULTS, app: 'shop.example' })
  })
})

describe('filterRows', () => {
  const blog = { type: 'app', name: 'blog.example', project: 'Storefront' }
  const repo = { type: 'repo', name: 'me/shop', project: 'Storefront' }
  const server = { type: 'server', name: 'tools-1', project: 'Internal tools' }

  it('keeps a project', () => {
    const rows = [row(), row({ source: server })]
    expect(filterRows(rows, { ...DEFAULTS, project: 'Internal tools' }, NOW)).toEqual([rows[1]])
  })

  it('adds up picks across source kinds', () => {
    const rows = [row(), row({ source: blog }), row({ source: repo })]
    const f = { ...DEFAULTS, app: 'shop.example', repo: 'me/shop' }
    expect(filterRows(rows, f, NOW)).toEqual([rows[0], rows[2]])
  })

  it('keeps a severity', () => {
    const rows = [row(), row({ severity: 'critical' })]
    expect(filterRows(rows, { ...DEFAULTS, severity: 'critical' }, NOW)).toEqual([rows[1]])
  })

  it('keeps the time range', () => {
    const rows = [row({ at: hoursAgo(5) }), row({ at: hoursAgo(50) })]
    expect(filterRows(rows, { ...DEFAULTS, time: '24h' }, NOW)).toEqual([rows[0]])
  })

  it('keeps a threat that is still open, however old', () => {
    const rows = [
      row({ at: hoursAgo(500), openUntilFixed: true }),
      row({ at: hoursAgo(500), openUntilFixed: true, fixedAt: hoursAgo(400) }),
      row({ at: hoursAgo(500), openUntilFixed: true, fixedAt: hoursAgo(2) }),
    ]
    expect(filterRows(rows, DEFAULTS, NOW)).toEqual([rows[0], rows[2]])
  })

  it('searches the title, the source and the extra words', () => {
    const rows = [row({ title: 'SSH key' }), row({ source: blog }), row({ words: 'a91f3c2' })]
    expect(filterRows(rows, { ...DEFAULTS, q: 'ssh' }, NOW)).toEqual([rows[0]])
    expect(filterRows(rows, { ...DEFAULTS, q: 'BLOG' }, NOW)).toEqual([rows[1]])
    expect(filterRows(rows, { ...DEFAULTS, q: 'a91f' }, NOW)).toEqual([rows[2]])
  })
})

describe('moving between pages', () => {
  it('keeps the filters and drops the tab', () => {
    expect(carryFilters('?tab=server&app=shop.example&time=30d')).toBe('?app=shop.example&time=30d')
    expect(carryFilters('?tab=server')).toBe('')
    expect(monitorSearch('', 'cloud')).toBe('?tab=cloud')
  })
})
