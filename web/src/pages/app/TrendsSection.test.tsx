// Tests for the Trends block on the App Overview: the empty state under two reports, the time range
// offering only what the API answers and asking for the range picked, a render with data (charts for
// the groups, open issues and uptime), open issues now with how they moved and the severity
// drop-down (lib/openTrend), and time to fix folded to one plain line with its numbers on click.
// The charts are stubbed (Recharts needs a layout).
// Uses: vitest, @testing-library/react, TrendsSection, lib/openTrend. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { TrendsData } from '@/api/types'
import { openCount, openNow } from '@/lib/openTrend'
import { TrendsSection } from './TrendsSection'

const useTrends = vi.fn()
vi.mock('@/api/hooks', () => ({ useTrends: (...a: unknown[]) => useTrends(...a) }))
vi.mock('@/components/TrendCharts', () => ({
  GroupScoreChart: ({ label }: { label: string }) => <div data-testid="score-chart">{label}</div>,
  OpenIssuesChart: ({ pick }: { pick: string }) => <div data-testid="open-chart">{pick}</div>,
  UptimeChart: () => <div data-testid="uptime-chart" />,
}))

const stats = (count: number, median: number | null, average: number | null) => ({
  count,
  median_days: median,
  average_days: average,
})
const data: TrendsData = {
  days: 30,
  reports: 3,
  scores: [],
  open_issues: [],
  uptime: { available: true, days: [], percent: 99.5, covers_days: 30 },
  time_to_fix: {
    overall: stats(3, 4, 5.5),
    by_severity: { critical: stats(1, 9, 9), medium: stats(2, 3, 3.5), info: stats(0, null, null) },
    oldest_open_critical_days: 12,
  },
}

const daysAgo = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString()
const open = (n: number, critical: number, medium: number, info: number) => ({
  scan_id: n,
  at: daysAgo(n),
  critical,
  medium,
  info,
})

describe('open issues in numbers and words', () => {
  const points = [open(29.5, 3, 17, 14), open(15, 4, 15, 16), open(1, 5, 13, 15)]

  it('counts all severities or one, and compares with the start of the range', () => {
    expect(openCount(points[0], 'all')).toBe(34)
    expect(openNow(points, 'all', 30)).toEqual({
      count: 33,
      line: 'open now, 1 fewer than 30 days ago',
    })
    expect(openNow(points, 'critical', 30)?.line).toBe('critical open now, 2 more than 30 days ago')
    expect(openNow([points[0], { ...points[2], info: 16 }], 'all', 30)?.line).toBe(
      'open now, same as 30 days ago',
    )
  })

  it('names the day of the first report when it came well after the range began', () => {
    const late = points.slice(1)
    const day = new Date(late[0].at).toLocaleDateString(undefined, {
      day: 'numeric',
      month: 'short',
    })
    expect(openNow(late, 'all', 30)?.line).toBe(`open now, 2 fewer than on ${day}`)
    expect(openNow([points[2]], 'info', 30)).toEqual({ count: 15, line: 'info open now' })
    expect(openNow([], 'all', 30)).toBeNull()
  })
})

describe('Trends section', () => {
  beforeEach(() => useTrends.mockReset())

  it('shows open issues now beside the title and one severity at a time', async () => {
    const user = userEvent.setup()
    useTrends.mockReturnValue({
      data: { ...data, open_issues: [open(29.5, 3, 17, 14), open(1, 5, 13, 15)] },
      isLoading: false,
    })
    render(<TrendsSection appId={3} />)
    expect(screen.getByText('33')).toBeInTheDocument()
    expect(screen.getByText('open now, 1 fewer than 30 days ago')).toBeInTheDocument()
    expect(screen.getByTestId('open-chart')).toHaveTextContent('all')
    await user.click(screen.getByRole('combobox', { name: 'Which issues' }))
    await user.click(screen.getByRole('option', { name: 'Critical' }))
    expect(screen.getByTestId('open-chart')).toHaveTextContent('critical')
    expect(screen.getByText('5')).toBeInTheDocument()
    expect(screen.getByText('critical open now, 2 more than 30 days ago')).toBeInTheDocument()
  })

  it('shows the empty state with fewer than two reports', () => {
    useTrends.mockReturnValue({ data: { ...data, reports: 1 }, isLoading: false })
    render(<TrendsSection appId={3} />)
    expect(screen.getByText('Trends show after the second report')).toBeInTheDocument()
    expect(screen.queryByTestId('open-chart')).toBeNull()
  })

  it('asks for the period picked', async () => {
    useTrends.mockReturnValue({ data, isLoading: false })
    render(<TrendsSection appId={3} />)
    expect(useTrends).toHaveBeenLastCalledWith(3, 30)
    await userEvent.click(screen.getByRole('button', { name: 'Last 90 days' }))
    expect(useTrends).toHaveBeenLastCalledWith(3, 90)
    expect(screen.getByRole('button', { name: 'Last 90 days' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    await userEvent.click(screen.getByRole('button', { name: 'Last 365 days' }))
    expect(useTrends).toHaveBeenLastCalledWith(3, 365)
  })

  it('offers only the ranges the API answers', () => {
    useTrends.mockReturnValue({ data, isLoading: false })
    render(<TrendsSection appId={3} />)
    const group = screen.getByRole('group', { name: 'Time range' })
    expect(
      within(group)
        .getAllByRole('button')
        .map((b) => b.textContent),
    ).toEqual(['Last 30 days', 'Last 90 days', 'Last 365 days'])
  })

  it('renders the charts', () => {
    useTrends.mockReturnValue({ data, isLoading: false })
    render(<TrendsSection appId={3} />)
    expect(screen.getAllByTestId('score-chart').map((e) => e.textContent)).toEqual([
      'Security',
      'Exposure',
      'Speed',
      'Email and domain',
    ])
    expect(screen.getByTestId('open-chart')).toBeInTheDocument()
    expect(screen.getByTestId('uptime-chart')).toBeInTheDocument()
    expect(screen.getByText('99.5% overall')).toBeInTheDocument()
  })

  it('folds time to fix to one line, with every number on click', async () => {
    useTrends.mockReturnValue({ data, isLoading: false })
    render(<TrendsSection appId={3} />)
    const line = screen.getByRole('button', { name: /Issues get fixed in about 4 days/ })
    expect(line).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByRole('table')).toBeNull()
    await userEvent.click(line)
    const rows = within(screen.getByRole('table')).getAllByRole('row')
    expect(rows.map((r) => [...r.children].map((c) => c.textContent))).toEqual([
      ['Issues', 'Usually (median)', 'Average', 'Fixed'],
      ['All', '4 days', '5.5 days', '3'],
      ['Fix now', '9 days', '9 days', '1'],
      ['Fix soon', '3 days', '3.5 days', '2'],
      ['Good to know', '-', '-', '0'],
    ])
    expect(screen.getByText('Oldest open fix-now issue: 12 days.')).toBeInTheDocument()
  })

  it('says so when nothing was fixed in the period, or nothing is open', () => {
    const none = {
      ...data.time_to_fix,
      overall: stats(0, null, null),
      oldest_open_critical_days: null,
    }
    useTrends.mockReturnValue({ data: { ...data, time_to_fix: none }, isLoading: false })
    render(<TrendsSection appId={3} />)
    expect(
      screen.getByRole('button', { name: /No issues fixed in this period/ }),
    ).toBeInTheDocument()
  })

  it('says so when the uptime monitor cannot be reached', () => {
    useTrends.mockReturnValue({
      data: { ...data, uptime: { available: false, days: [], percent: null, covers_days: 30 } },
      isLoading: false,
    })
    render(<TrendsSection appId={3} />)
    expect(screen.getByText(/uptime monitor can't be reached/)).toBeInTheDocument()
  })
})
