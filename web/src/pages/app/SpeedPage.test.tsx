// Tests for the Speed page: the app's open speed issues, each with Mark as expected, and the score
// history cut to the time range picked.
// Uses: vitest, @testing-library/react, SpeedPage. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import SpeedPage from './SpeedPage'

let asked: { category?: string[] } = {}
let history: { at: string; score: number }[] = []

vi.mock('./AppLayout', () => ({
  useAppContext: () => ({ id: 1, host: 'shop.test', url: 'https://shop.test' }),
}))
vi.mock('@/components/ScoreChart', () => ({
  ScoreChart: ({ history: h }: { history: unknown[] }) => (
    <div data-testid="chart">{h.length} points</div>
  ),
}))
vi.mock('@/api/hooks', () => ({
  useSpeed: () => ({
    isLoading: false,
    data: {
      checked_at: '2026-11-01T00:00:00Z',
      errors: [],
      skipped: false,
      crux: null,
      pages: [
        {
          url: 'https://shop.test/',
          history,
          latest: { at: '2026-11-01T00:00:00Z', score: 60, opportunities: [] },
        },
      ],
    },
  }),
  useIssues: (f: typeof asked) => {
    asked = f
    return {
      isLoading: false,
      data: {
        items: [
          {
            id: 4,
            app_id: 1,
            title: 'Page is slow',
            location: 'https://shop.test/',
            severity: 'medium',
            status: 'open',
            source: 'speed',
            manual_fixed: false,
            evidence: {},
            first_seen: '2026-10-01T00:00:00Z',
          },
        ],
      },
    }
  },
}))
vi.mock('@/api/hooks-issues', () => ({
  useBulkIssues: () => ({ mutate: vi.fn(), isPending: false }),
}))

describe('Speed page score history', () => {
  const daysAgo = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString()
  const show = () =>
    render(
      <MemoryRouter>
        <SpeedPage />
      </MemoryRouter>,
    )

  afterEach(() => {
    history = []
  })

  it('cuts the chart to the range picked', async () => {
    history = [50, 20, 5, 1].map((n) => ({ at: daysAgo(n), score: 70 }))
    show()
    expect(screen.getByTestId('chart')).toHaveTextContent('3 points') // Last 30 days
    expect(screen.getByText(/^3 tests/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Last 90 days' }))
    expect(screen.getByTestId('chart')).toHaveTextContent('4 points')
    await userEvent.click(screen.getByRole('button', { name: 'Last 7 days' }))
    expect(screen.getByTestId('chart')).toHaveTextContent('2 points')
  })

  it('says so when a range has too few tests, and offers no range with none at all', async () => {
    history = [50, 40].map((n) => ({ at: daysAgo(n), score: 70 }))
    const { unmount } = show()
    expect(screen.queryByTestId('chart')).toBeNull()
    expect(screen.getByText(/Fewer than two tests in this range/)).toBeInTheDocument()
    unmount()
    history = []
    show()
    expect(screen.getByText(/The chart needs two tests/)).toBeInTheDocument()
    expect(screen.queryByRole('group', { name: 'Time range' })).toBeNull()
  })
})

describe('Speed page issues', () => {
  it('lists the open speed issues with Mark as expected', () => {
    render(
      <MemoryRouter>
        <SpeedPage />
      </MemoryRouter>,
    )
    expect(asked.category).toEqual(['speed'])
    expect(screen.getByText('Page is slow')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Mark as expected' })).toBeInTheDocument()
  })
})
