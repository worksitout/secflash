// Tests for the app breadcrumb: every app page but Overview starts with "<App> › Overview › <Page>"
// (both the app and Overview link back), and every link on the Overview tiles to an app page lands
// on a page with that breadcrumb. (The Issues tiles' list has its own, see IssuesPage.test.)
// Uses: vitest, @testing-library/react, react-router, AppLayout, OverviewPage. Used by: `pnpm test`.
import { cleanup, render, screen, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import OverviewPage from './OverviewPage'
import AppLayout from './AppLayout'

const app = {
  id: 3,
  name: 'Shop',
  url: 'https://shop.example',
  host: 'shop.example',
  status: 'active',
  last_scan_at: '2026-10-17T10:00:00Z',
  open_issues: { critical: 2, medium: 5, info: 0 },
}
const summary = {
  scores: { security: 78, speed: 92, uptime: 100, email: 60, re_exposure: 85, overall: 83 },
  ssl_days_left: 40,
  basis: {},
}
vi.mock('@/api/hooks', () => ({
  useApp: () => ({ data: app, isLoading: false }),
  useIssues: () => ({ data: { items: [], total: 0 }, isLoading: false }),
  useScans: () => ({ data: [{ id: 14, status: 'done' }], isLoading: false }),
  useAppSummary: () => ({ data: summary, isLoading: false }),
  useUptime: () => ({ data: undefined }),
  useRefreshAll: () => () => undefined,
}))
vi.mock('@/components/NewScanDialog', () => ({ NewScanButton: () => null }))
vi.mock('@/components/ScanRow', () => ({ ScanRow: () => null }))
vi.mock('./TrendsSection', () => ({ TrendsSection: () => null }))
vi.mock('./AppTimeline', () => ({ AppTimeline: () => null }))

function at(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/apps/:id" element={<AppLayout />}>
          <Route path="overview" element={<OverviewPage />} />
          <Route path="*" element={<p>page body</p>} />
        </Route>
      </Routes>
    </MemoryRouter>,
  )
}

function crumbs() {
  return screen.getByRole('navigation', { name: 'Breadcrumb' })
}

describe('App breadcrumb', () => {
  it('leads back to Overview from an app page', () => {
    at('/apps/3/uptime')
    const nav = crumbs()
    expect(nav).toHaveTextContent('ShopOverviewUptime and SSL')
    expect(within(nav).getByRole('link', { name: 'Shop' })).toHaveAttribute(
      'href',
      '/apps/3/overview',
    )
    expect(within(nav).getByRole('link', { name: 'Overview' })).toHaveAttribute(
      'href',
      '/apps/3/overview',
    )
    expect(within(nav).getByText('Uptime and SSL')).toHaveAttribute('aria-current', 'page')
  })

  it('ends at Overview on Overview itself', () => {
    at('/apps/3/overview')
    const trail = within(screen.getByRole('navigation', { name: 'Breadcrumb' }))
    expect(trail.getByText('Overview')).toHaveAttribute('aria-current', 'page')
  })

  it('is on every app page an Overview tile links to', () => {
    at('/apps/3/overview')
    const hrefs = screen
      .getAllByRole('link')
      .map((a) => a.getAttribute('href') ?? '')
      .filter((h) => h.startsWith('/apps/3/'))
    expect(hrefs.length).toBeGreaterThanOrEqual(6)
    cleanup()
    // Overview itself is the end of the trail there, not a link.
    for (const href of new Set(hrefs.filter((h) => h !== '/apps/3/overview'))) {
      at(href)
      expect(within(crumbs()).getByRole('link', { name: 'Overview' })).toBeInTheDocument()
      expect(within(crumbs()).getByText(/./, { selector: '[aria-current="page"]' })).toBeTruthy()
      cleanup()
    }
  })
})
