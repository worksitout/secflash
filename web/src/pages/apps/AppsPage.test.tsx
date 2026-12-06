// Tests for the Apps accordion: a collapsed row shows name, uptime and last report; one row opens at
// a time (opening another closes the first) by a click on the row or the chevron button, or the
// keyboard; the name is a link to the app and a separate Tab stop; pending apps keep Approve and
// Reject; the open row shows the last report's link. Add app is the header's action (New report is
// on each row), and a repo-only app shows its repo, not an address or uptime. The open row shows the
// scores; 30 apps show 25 with "Showing 25 of 30" and Load more brings the rest. Pin is in the
// ⋯ and right-click menus; pinned apps come first, in their usual order, with a pin mark.
// Uses: vitest, @testing-library/react, react-router MemoryRouter, AppsPage. Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import AppsPage from './AppsPage'

const app = (id: number, name: string, status = 'active') => ({
  id,
  name,
  url: `https://${name.toLowerCase()}.test/`,
  status,
  last_scan_at: id === 1 ? new Date(Date.now() - 3 * 3600_000).toISOString() : null,
  open_issues: { critical: 1, medium: 2, info: 0 },
})
const repoOnly = { ...app(4, 'Postboard'), url: null, host: null, repo: 'owner/postboard' }
const apps = [app(1, 'Shop'), app(2, 'Blog'), app(3, 'Docs', 'pending'), repoOnly]
let listed: unknown[] = apps
const mutate = vi.fn()

vi.mock('@/api/hooks', () => ({
  useApps: () => ({ data: listed }),
  useHome: () => ({
    data: {
      apps: [
        {
          app: apps[0],
          scores: { security: 82, speed: 61, uptime: 100, email: null, re_exposure: null },
          score_basis: { security: { ran: 6, of: 9, scan_id: 9 } },
          uptime: { available: true, healthy: true, uptime_30d: 0.9991, days: [] },
          ssl_days_left: 40,
        },
      ],
    },
  }),
  useScans: (appId: number) => ({
    isLoading: false,
    data:
      appId === 1
        ? [{ id: 9, app_id: 1, kind: 'custom', status: 'done', created_at: '', finished_at: '' }]
        : [],
  }),
  useAppAction: () => ({ mutate, isPending: false }),
  useDeleteApp: () => ({ mutate, isPending: false }),
}))
let pinned = new Set<number>()
const pinMutate = vi.fn()
vi.mock('@/api/hooks-pins', async (original) => ({
  ...(await original<typeof import('@/api/hooks-pins')>()),
  usePinnedApps: () => pinned,
  usePinApp: () => ({ mutate: pinMutate }),
}))
vi.mock('@/api/hooks-trash', () => ({
  useMoveToTrash: () => ({ mutate, isPending: false }),
  useRestoreFromTrash: () => ({ mutate, isPending: false }),
  useRenameApp: () => ({ mutate, isPending: false }),
  useRenameReport: () => ({ mutate, isPending: false }),
}))
vi.mock('@/api/hooks-projects', () => ({ useRenameProject: () => ({ mutate, isPending: false }) }))
vi.mock('@/components/NewScanDialog', () => ({
  NewScanButton: () => <button type="button">New scan</button>,
}))
vi.mock('@/components/AddAppDialog', () => ({
  AddAppButton: () => <button type="button">Add app</button>,
}))
vi.mock('@/components/DuplicateAppDialog', () => ({
  DuplicateAppDialog: ({ open }: { open: boolean }) => (open ? <div role="dialog" /> : null),
}))

function setup() {
  return render(
    <MemoryRouter>
      <AppsPage />
    </MemoryRouter>,
  )
}

describe('apps accordion', () => {
  beforeEach(() => {
    listed = apps
    pinned = new Set()
    pinMutate.mockClear()
    localStorage.clear()
  })

  it('offers Pin in the ⋯ menu and on right-click', async () => {
    setup()
    await userEvent.click(screen.getByRole('button', { name: 'More actions for Blog' }))
    await userEvent.click(within(screen.getByRole('menu')).getByRole('menuitem', { name: 'Pin' }))
    expect(pinMutate).toHaveBeenCalledWith({ id: 2, pinned: true }, expect.anything())
    fireEvent.contextMenu(screen.getByTestId('app-row-1'))
    expect(
      within(await screen.findByRole('menu')).getByRole('menuitem', { name: 'Pin' }),
    ).toBeInTheDocument()
  })

  it('puts pinned apps first, in their usual order, with a pin mark and Unpin', async () => {
    pinned = new Set([4, 2])
    setup()
    const rows = screen.getAllByTestId(/^app-row-/).map((r) => r.dataset.testid)
    expect(rows).toEqual(['app-row-2', 'app-row-4', 'app-row-1'])
    expect(within(screen.getByTestId('app-row-2')).getByText('Pinned')).toBeInTheDocument()
    expect(within(screen.getByTestId('app-row-1')).queryByText('Pinned')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'More actions for Blog' }))
    await userEvent.click(within(screen.getByRole('menu')).getByRole('menuitem', { name: 'Unpin' }))
    expect(pinMutate).toHaveBeenCalledWith({ id: 2, pinned: false }, expect.anything())
  })

  it('sorts pinned apps before paging', () => {
    listed = Array.from({ length: 30 }, (_, i) => app(100 + i, `App${String(i).padStart(2, '0')}`))
    pinned = new Set([129])
    setup()
    const rows = screen.getAllByTestId(/^app-row-/)
    expect(rows).toHaveLength(25)
    expect(rows[0]).toHaveAttribute('data-testid', 'app-row-129')
  })

  it('shows the scores only in the opened row', async () => {
    setup()
    expect(screen.queryByRole('group', { name: 'Scores' })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Show details of Shop' }))
    const scores = screen.getByRole('group', { name: 'Scores' })
    expect(scores).toHaveTextContent('Security82')
    expect(scores).toHaveTextContent('6 of 9 checks')
    expect(scores).toHaveTextContent('EmailNo data yet')
  })

  it('shows 25 of 30 apps and loads the rest on Load more', async () => {
    listed = Array.from({ length: 30 }, (_, i) => app(100 + i, `App${String(i).padStart(2, '0')}`))
    setup()
    expect(screen.getAllByTestId(/^app-row-/)).toHaveLength(25)
    expect(screen.getByText('Showing 25 of 30')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Load more' }))
    expect(screen.getAllByTestId(/^app-row-/)).toHaveLength(30)
    expect(screen.getByText('Showing 30 of 30')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Load more' })).toBeNull()
  })

  it('puts Add app in the header, with no subtitle and no New report there', () => {
    setup()
    const header = screen.getByRole('heading', { name: 'Apps' }).closest('header, div')
    expect(screen.getAllByRole('button', { name: 'Add app' })).toHaveLength(1)
    expect(header).not.toHaveTextContent('uptime monitoring')
    expect(screen.queryByText(/Reports run only when you start one/)).toBeNull()
  })

  it('shows a repo-only app by its repo, without uptime', async () => {
    setup()
    const row = screen.getByTestId('app-row-4')
    expect(row).toHaveTextContent('Repo only')
    expect(row).not.toHaveTextContent('uptime')
    await userEvent.click(screen.getByRole('button', { name: 'Show details of Postboard' }))
    const panel = screen.getByRole('region', { name: 'Postboard' })
    expect(within(panel).getByText('owner/postboard')).toBeInTheDocument()
    expect(within(panel).queryByRole('group', { name: 'Uptime, last 30 days' })).toBeNull()
  })

  it('shows name, uptime and last report collapsed, and opens one row at a time', async () => {
    setup()
    const shop = screen.getByRole('button', { name: 'Show details of Shop' })
    const blog = screen.getByRole('button', { name: 'Show details of Blog' })
    const shopRow = screen.getByTestId('app-row-1')
    expect(shop).toHaveAttribute('aria-expanded', 'false')
    expect(shop).toHaveAttribute('aria-controls', 'app-panel-1')
    expect(shopRow).toHaveTextContent('99.91% uptime')
    expect(shopRow).toHaveTextContent('Last report 3 hours ago')
    expect(screen.getByTestId('app-row-2')).toHaveTextContent('No report yet')
    expect(screen.queryByRole('region')).toBeNull()

    // A click anywhere on the row (not the name) opens it.
    await userEvent.click(within(shopRow).getByText('Last report 3 hours ago'))
    expect(shop).toHaveAttribute('aria-expanded', 'true')
    expect(shop).toHaveAccessibleName('Hide details of Shop')
    const panel = screen.getByRole('region', { name: 'Shop' })
    expect(within(panel).getByText('https://shop.test/')).toBeInTheDocument()
    expect(within(panel).getByRole('link', { name: 'View report' })).toHaveAttribute(
      'href',
      '/reports/9',
    )
    expect(within(panel).getByRole('link', { name: 'Open app' })).toHaveAttribute(
      'href',
      '/apps/1/overview',
    )
    expect(within(panel).getByText('40 days left', { exact: false })).toBeInTheDocument()

    blog.focus()
    await userEvent.keyboard('{Enter}')
    expect(blog).toHaveAttribute('aria-expanded', 'true')
    expect(shop).toHaveAttribute('aria-expanded', 'false')
    expect(screen.getAllByRole('region')).toHaveLength(1)

    await userEvent.click(blog)
    expect(screen.queryByRole('region')).toBeNull()
  })

  it('groups the open row into small flat containers', async () => {
    setup()
    await userEvent.click(screen.getByRole('button', { name: 'Show details of Shop' }))
    const panel = screen.getByRole('region', { name: 'Shop' })
    const groups = within(panel).getAllByRole('group')
    expect(groups.map((g) => g.getAttribute('aria-label'))).toEqual([
      'Scores',
      'Open issues',
      'Last report',
      'Uptime, last 30 days',
      'Status',
      'SSL',
    ])
    // Flat groups, not cards: a thin line and no surface or shadow of their own.
    for (const g of groups) {
      expect(g).toHaveClass('border', 'border-line')
      expect(g).not.toHaveClass('surface')
    }
    expect(groups[1].parentElement).toHaveClass('grid-cols-2')
    expect(groups[5]).toHaveTextContent('40 days left')
  })

  it('keeps Duplicate out of sight, in the ⋯ menu with the rarer actions', async () => {
    setup()
    await userEvent.click(screen.getByRole('button', { name: 'Show details of Shop' }))
    const panel = within(screen.getByRole('region', { name: 'Shop' }))
    expect(panel.queryByRole('button', { name: /Duplicate/ })).toBeNull()
    expect(panel.queryByRole('link', { name: /New preview/ })).toBeNull()
    expect(panel.getByRole('link', { name: 'Open app' })).toBeInTheDocument()
    expect(panel.getByRole('button', { name: 'New scan' })).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'More actions for Shop' }))
    const menu = within(screen.getByRole('menu'))
    expect(menu.getByRole('menuitem', { name: /New preview/ })).toHaveAttribute(
      'href',
      '/apps/1/settings#previews',
    )
    expect(menu.getByRole('menuitem', { name: /App settings/ })).toHaveAttribute(
      'href',
      '/apps/1/settings',
    )
    await userEvent.click(menu.getByRole('menuitem', { name: /Duplicate/ }))
    expect(await screen.findByRole('dialog')).toBeInTheDocument()
  })

  it('makes the name a link that opens the app, without toggling the row', async () => {
    setup()
    const name = within(screen.getByTestId('app-row-1')).getByRole('link', { name: 'Shop' })
    expect(name).toHaveAttribute('href', '/apps/1/overview')
    // The link, the ⋯ button and the expand button are separate Tab stops, in that order.
    name.focus()
    await userEvent.tab()
    expect(screen.getByRole('button', { name: 'More actions for Shop' })).toHaveFocus()
    await userEvent.tab()
    expect(screen.getByRole('button', { name: 'Show details of Shop' })).toHaveFocus()
    expect(name.closest('button')).toBeNull()
  })

  it('keeps Approve and Reject visible on a pending app', () => {
    setup()
    expect(screen.getByRole('button', { name: /Approve/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Reject/ })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /details of Docs/ })).toBeNull()
  })
})
