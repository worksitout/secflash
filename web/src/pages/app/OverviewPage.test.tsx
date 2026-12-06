// Tests for the App Overview score strip: each cell links to its page (severity counts to the
// filtered Issues list), the hint lines say what a score is based on and how it moved, and the hint
// shows on keyboard focus too; the open issues paged 10 at a time; the header's "Repo: not linked"
// line; the uptime card's range tabs. Uses: vitest, @testing-library/react, OverviewPage,
// lib/tileTips.
// Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { App } from '@/api/types'
import { severityTip, tileTip } from '@/lib/tileTips'
import OverviewPage from './OverviewPage'

const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString()

const summary = {
  scores: { security: 78, speed: 92, uptime: 100, email: 60, re_exposure: 85, overall: 83 },
  ssl_days_left: 40,
  basis: {
    security: { at: hoursAgo(2), scan_id: 14, open: 8, delta: 4, since_scan_id: 13 },
    speed: { at: hoursAgo(2), scan_id: 14, strategy: 'mobile' },
    email: { at: hoursAgo(2), scan_id: 14, open: 1 },
    re_exposure: { at: null, scan_id: null, open: 0 },
    ssl: { at: hoursAgo(2), scan_id: 14 },
  },
}
let issueTotal = 0
let uptime: object | undefined
const UP = {
  available: true,
  known: true,
  healthy: true,
  response_time_ms: 120,
  uptime: { '30d': 0.999 },
  days: [
    { date: '2026-11-09', down_minutes: 0 },
    { date: '2026-11-10', down_minutes: 12 },
  ],
}
const issueCalls: { limit?: number; offset?: number }[] = []
const uptimeCalls: unknown[][] = []
vi.mock('@/api/hooks', () => ({
  useIssues: (f: { limit?: number; offset?: number }) => {
    issueCalls.push(f)
    return { data: { items: issueTotal ? [{ id: 1 }] : [], total: issueTotal }, isLoading: false }
  },
  useUptime: (...a: unknown[]) => {
    uptimeCalls.push(a)
    return { data: uptime }
  },
  useScans: () => ({ data: [{ id: 14, status: 'done' }], isLoading: false }),
  useAppSummary: () => ({ data: summary, isLoading: false }),
  useRefreshAll: () => () => undefined,
}))
vi.mock('./TrendsSection', () => ({ TrendsSection: () => null }))
vi.mock('@/components/IssueRow', () => ({ IssueRow: () => null }))
vi.mock('./AppTimeline', () => ({ AppTimeline: () => null }))
vi.mock('@/components/NewScanDialog', () => ({ NewScanButton: () => null }))
vi.mock('@/components/ScanRow', () => ({ ScanRow: () => null }))
const app = {
  id: 3,
  name: 'Shop',
  url: 'https://shop.example',
  status: 'active',
  last_scan_at: hoursAgo(2),
  open_issues: { critical: 2, medium: 5, info: 0 },
  repo: 'me/shop',
} as unknown as App
vi.mock('./AppLayout', () => ({ useAppContext: () => app }))

describe('Overview tiles', () => {
  it('says "Repo: not linked" with a link to the repo block only when no repo is linked', () => {
    const { unmount } = render(
      <MemoryRouter>
        <OverviewPage />
      </MemoryRouter>,
    )
    expect(screen.queryByText(/Repo: not linked/)).toBeNull()
    unmount()
    app.repo = null
    try {
      render(
        <MemoryRouter>
          <OverviewPage />
        </MemoryRouter>,
      )
      expect(screen.getByText(/Repo: not linked/)).toBeInTheDocument()
      expect(
        screen.getByRole('link', { name: 'Link a GitHub repo in App settings' }),
      ).toHaveAttribute('href', '/apps/3/settings#github-repo')
    } finally {
      app.repo = 'me/shop'
    }
  })

  it('link to their detail pages and the filtered issues', () => {
    render(
      <MemoryRouter>
        <OverviewPage />
      </MemoryRouter>,
    )
    const href = (name: RegExp) => screen.getByRole('link', { name }).getAttribute('href')
    expect(href(/^Security/)).toBe('/apps/3/security')
    expect(href(/^Speed/)).toBe('/apps/3/speed')
    expect(href(/^Uptime/)).toBe('/apps/3/uptime')
    expect(href(/^Email/)).toBe('/apps/3/email')
    expect(href(/^Exposure/)).toBe('/apps/3/exposure')
    expect(href(/^SSL certificate/)).toBe('/apps/3/uptime#certificate')
    expect(href(/^Critical/)).toBe('/issues?app=3&severity=critical&from=app')
    expect(href(/^Info/)).toBe('/issues?app=3&severity=info&from=app')
    expect(screen.queryByText('RE exposure')).toBeNull()
  })

  it('shows the hint on keyboard focus', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <OverviewPage />
      </MemoryRouter>,
    )
    await user.tab()
    expect(screen.getByRole('link', { name: /^Security/ })).toHaveFocus()
    expect(await screen.findByRole('tooltip')).toHaveTextContent(
      '8 open issues · updated 2 hours ago (report #14) · +4 since report #13',
    )
  })

  it('pages the open issues 10 at a time', async () => {
    const user = userEvent.setup()
    issueTotal = 25
    try {
      render(
        <MemoryRouter>
          <OverviewPage />
        </MemoryRouter>,
      )
      expect(issueCalls.at(-1)).toMatchObject({ limit: 10, offset: 0 })
      expect(screen.getByText('1–10 of 25')).toBeInTheDocument()
      expect(screen.getByRole('button', { name: 'Previous 10 open issues' })).toBeDisabled()
      await user.click(screen.getByRole('button', { name: 'Next 10 open issues' }))
      await user.click(screen.getByRole('button', { name: 'Next 10 open issues' }))
      expect(issueCalls.at(-1)).toMatchObject({ limit: 10, offset: 20 })
      expect(screen.getByText('21–25 of 25')).toBeInTheDocument()
      expect(screen.getByRole('button', { name: 'Next 10 open issues' })).toBeDisabled()
    } finally {
      issueTotal = 0
    }
  })

  it('shows the uptime strip for the range picked, with a link to the Uptime and SSL page', async () => {
    uptime = UP
    try {
      render(
        <MemoryRouter>
          <OverviewPage />
        </MemoryRouter>,
      )
      const card = within(screen.getByRole('region', { name: 'Uptime' }))
      expect(card.getAllByTestId('uptime-bar')).toHaveLength(2)
      expect(card.getByText('99.90% · response time 120 ms')).toBeInTheDocument()
      expect(card.getByRole('link', { name: /Uptime and SSL/ })).toHaveAttribute(
        'href',
        '/apps/3/uptime',
      )
      expect(uptimeCalls.at(-1)).toEqual([3, true, 30])
      await userEvent.click(card.getByRole('button', { name: 'Last 90 days' }))
      expect(uptimeCalls.at(-1)).toEqual([3, true, 90])
    } finally {
      uptime = undefined
    }
  })

  it('hides the pager when the issues fit on one page', () => {
    render(
      <MemoryRouter>
        <OverviewPage />
      </MemoryRouter>,
    )
    expect(screen.queryByRole('navigation', { name: 'Pages of open issues' })).toBeNull()
  })

  it('words the hints', () => {
    expect(tileTip('speed', summary.basis.speed)).toBe(
      'Mobile performance · measured 2 hours ago (report #14)',
    )
    expect(tileTip('re_exposure', summary.basis.re_exposure)).toBe(
      '0 open giveaways · not checked yet',
    )
    expect(
      tileTip('security', { at: null, scan_id: null, open: 1, delta: 0, since_scan_id: 2 }),
    ).toBe('1 open issue · not checked yet · no change since report #2')
    expect(severityTip(0, 'info')).toBe('No open info issues')
    expect(severityTip(2, 'critical')).toBe('Open the 2 critical issues')
  })
})
