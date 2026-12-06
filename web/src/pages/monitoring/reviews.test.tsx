// Tests for pull request reviews on Repo updates: one row per pull request with how it ended, a
// review that couldn't run listed under Flagged (never read as clean), a clean pass kept off
// Flagged, package changes on the Packages tab, and the panel: what the change added with its place
// on GitHub, what wasn't checked, what didn't reach the pull request, and the link to it.
// Uses: vitest, @testing-library/react, MonitoringLayout, RepoUpdatesPage (data hooks mocked).
// Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import type { ReviewRow } from '@/api/hooks-monitoring'
import MonitoringLayout from './MonitoringLayout'
import RepoUpdatesPage from './RepoUpdatesPage'

let reviews: ReviewRow[] = []

vi.mock('@/api/hooks-monitoring', () => ({
  useMonitorFeed: () => ({ data: [], isLoading: false }),
  useReviews: () => ({ data: reviews, isError: false }),
  useMonitoringSetup: () => ({ data: { finished: true, steps: [] }, isLoading: false }),
  useFinishMonitoringSetup: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock('@/api/hooks', () => ({
  useIssue: () => ({ data: undefined, isLoading: false }),
  useApps: () => ({ data: [] }),
}))
vi.mock('@/api/hooks-projects', () => ({ useProjects: () => ({ data: [] }) }))
vi.mock('@/api/hooks-alerts', () => ({ useUnseenCount: () => ({ data: 0 }) }))
vi.mock('./sources', () => ({
  useMonitorSources: () => ({
    ready: true,
    projects: ['Store'],
    apps: [],
    repos: [{ type: 'repo', name: 'acme/shop', project: 'Store' }],
    servers: [],
  }),
}))
vi.mock('@/components/UserMenu', () => ({ UserMenu: () => null }))
vi.mock('@/components/CommandBar', () => ({ CommandBarButton: () => null }))

const review = (over: Partial<ReviewRow>): ReviewRow => ({
  id: 1,
  app_id: 1,
  app_name: 'shop',
  project: 'Store',
  repo: 'acme/shop',
  number: 48,
  title: 'Add gift cards',
  url: 'https://github.com/acme/shop/pull/48',
  commit: '9d41c07',
  at: new Date().toISOString(),
  status: 'done',
  verdict: 'pass',
  error: '',
  severity: 'info',
  items: [],
  more_items: 0,
  added: [],
  removed: [],
  changed: [],
  unchecked: [],
  not_posted: '',
  ...over,
})

const key = {
  code: 'SF-SEC-701',
  severity: 'critical',
  title: 'A stripe-access-token was committed in lib/giftcards.ts',
  summary: '',
  fix: 'Rotate it, then remove it from the file.',
  file: 'lib/giftcards.ts',
  line: 12,
  link: 'https://github.com/acme/shop/blob/9d41c07/lib/giftcards.ts#L12',
  dev_only: false,
  on_live_site: false,
  known_exploited: false,
  epss_percent: null,
}

const open = (path = '/monitoring/repo-updates') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="monitoring" element={<MonitoringLayout />}>
          <Route path="repo-updates" element={<RepoUpdatesPage />} />
        </Route>
      </Routes>
    </MemoryRouter>,
  )

const list = () => within(screen.getByRole('list', { name: 'Repo updates' }))

beforeEach(() => {
  reviews = []
})

describe('Pull request reviews on Repo updates', () => {
  it('lists a failed review with its commit, and the panel says what the change added', () => {
    reviews = [
      review({
        verdict: 'fail',
        severity: 'critical',
        items: [key],
        unchecked: ['Known holes'],
        not_posted: 'The GitHub token can’t write to pull requests.',
      }),
    ]
    open()
    expect(list().getByText('Pull request #48: Add gift cards')).toBeInTheDocument()
    expect(list().getByText('Failed')).toBeInTheDocument()
    expect(list().getByText('Commit 9d41c07')).toBeInTheDocument()
    fireEvent.click(list().getByRole('button', { name: /Pull request #48/ }))
    const panel = within(screen.getByRole('dialog'))
    expect(panel.getByText(key.title)).toBeInTheDocument()
    expect(panel.getByRole('link', { name: /lib\/giftcards\.ts:12/ })).toHaveAttribute(
      'href',
      key.link,
    )
    expect(panel.getByText('Rotate it, then remove it from the file.')).toBeInTheDocument()
    expect(panel.getByText('Not checked: Known holes.')).toBeInTheDocument()
    expect(panel.getByText('The GitHub token can’t write to pull requests.')).toBeInTheDocument()
    expect(panel.getByRole('link', { name: /Open on GitHub/ })).toHaveAttribute(
      'href',
      'https://github.com/acme/shop/pull/48',
    )
  })

  it('shows a review that couldn’t run under Flagged, with the reason', () => {
    reviews = [review({ status: 'failed', verdict: '', error: 'acme/shop has no branch gone.' })]
    open()
    expect(list().getByText('Couldn’t run')).toBeInTheDocument()
    fireEvent.click(list().getByRole('button', { name: /Pull request #48/ }))
    expect(
      within(screen.getByRole('dialog')).getByText('acme/shop has no branch gone.'),
    ).toBeInTheDocument()
  })

  it('keeps a clean pass off Flagged', () => {
    reviews = [review({})]
    open()
    expect(screen.queryByRole('list', { name: 'Repo updates' })).toBeNull()
    expect(
      screen.getByText('No push or pull request added an issue in this range.'),
    ).toBeInTheDocument()
  })

  it('puts a pull request that touches packages on the Packages tab', () => {
    const pkg = { ecosystem: 'npm', name: 'stripe', version: '17.2.0', dev: false }
    reviews = [
      review({ id: 1, changed: [{ ...pkg, was: '16.12.0', major: true }] }),
      review({ id: 2, number: 49, title: 'Fix a typo' }),
    ]
    open('/monitoring/repo-updates?tab=packages')
    expect(list().getByText('Pull request #48: Add gift cards')).toBeInTheDocument()
    expect(list().getByText('Passed')).toBeInTheDocument()
    expect(list().queryByText(/Fix a typo/)).toBeNull()
    fireEvent.click(list().getByRole('button', { name: /Pull request #48/ }))
    const panel = within(screen.getByRole('dialog'))
    expect(panel.getByText(/stripe 16\.12\.0 → 17\.2\.0/)).toBeInTheDocument()
    expect(panel.getByText(/major jump/)).toBeInTheDocument()
    expect(panel.getByText('Nothing.')).toBeInTheDocument()
  })
})
