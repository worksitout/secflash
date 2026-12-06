// Tests for Home's app list: the apps are the same rows the Apps page has (name link, uptime, last
// report, expand button); the scores, uptime strip and SSL days are hidden until a row is opened;
// 30 apps show 25 with "Showing 25 of 30" and Load more brings the rest; a pending app is a row
// that still offers Approve; the list loads as row-shaped skeletons, and the top fixes and recent
// events stay around it. Pinned apps lead the list, marked with a pin.
// Uses: vitest, @testing-library/react, react-router MemoryRouter, HomePage. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import HomePage from './HomePage'

const day = (i: number) => ({ date: `2026-10-${String(i + 1).padStart(2, '0')}`, uptime: 1 })
const summary = (id: number, name: string, status = 'active') => ({
  app: {
    id,
    name,
    url: `https://${name.toLowerCase()}.test/`,
    status,
    last_scan_at: null,
    open_issues: { critical: 1, medium: 2, info: 0 },
  },
  app_id: id,
  scores: { security: 82, speed: 61, uptime: 100, email: null, re_exposure: null },
  score_basis: { security: { ran: 6, of: 9, scan_id: 9 } },
  open_issues: { critical: 1, medium: 2, info: 0 },
  uptime: {
    available: true,
    healthy: true,
    uptime_30d: 0.9991,
    days: Array.from({ length: 30 }, (_, i) => day(i)),
  },
  ssl_days_left: 40,
  email_verdict: null,
})
const few = [summary(1, 'Shop'), summary(2, 'Blog'), summary(3, 'Docs', 'pending')]
let home: { isLoading?: boolean; data?: unknown } = {}
const mutate = vi.fn()

vi.mock('@/api/hooks', () => ({
  useHome: () => home,
  useScans: () => ({ isLoading: false, data: [] }),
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
vi.mock('@/api/hooks-projects', () => ({
  useRenameProject: () => ({ mutate, isPending: false }),
  useProjects: () => ({ data: [] }),
}))
vi.mock('@/components/NewScanDialog', () => ({
  NewScanButton: () => <button type="button">New scan</button>,
}))
vi.mock('@/components/AddAppDialog', () => ({
  AddAppButton: () => <button type="button">Add app</button>,
}))
vi.mock('@/components/DuplicateAppDialog', () => ({ DuplicateAppDialog: () => null }))
vi.mock('@/components/FirstRunChecklist', () => ({ FirstRunChecklist: () => null }))
vi.mock('@/pages/monitoring/ThreatsLine', () => ({ ThreatsLine: () => null }))
vi.mock('./ReachBlock', () => ({ ReachBlock: () => null }))
vi.mock('@/pages/mcp/WaitingBanner', () => ({ McpWaitingOnHome: () => null }))
vi.mock('@/components/AdminOnly', () => ({
  useIsAdmin: () => true,
  AdminOnlyHint: () => null,
}))

function setup(apps: unknown[] = few) {
  home = {
    data: {
      top_fixes: [],
      apps,
      events: [{ id: 1, message: 'Shop went down', app_id: 1, at: '' }],
    },
  }
  return render(
    <MemoryRouter>
      <HomePage />
    </MemoryRouter>,
  )
}

describe('home app list', () => {
  beforeEach(() => {
    localStorage.clear()
    pinned = new Set()
  })

  it('puts a pinned app first, with a pin mark', () => {
    pinned = new Set([2])
    setup()
    const rows = screen.getAllByTestId(/^app-row-/)
    expect(rows.map((r) => r.dataset.testid)).toEqual(['app-row-2', 'app-row-1'])
    expect(within(rows[0]).getByText('Pinned')).toBeInTheDocument()
    expect(within(rows[1]).queryByText('Pinned')).toBeNull()
  })

  it('shows each app as the Apps row: name link, uptime, last report, expand button', () => {
    setup()
    const row = screen.getByTestId('app-row-1')
    expect(within(row).getByRole('link', { name: 'Shop' })).toHaveAttribute(
      'href',
      '/apps/1/overview',
    )
    expect(row).toHaveTextContent('99.91% uptime')
    expect(row).toHaveTextContent('No report yet')
    expect(screen.getByRole('button', { name: 'Show details of Shop' })).toHaveAttribute(
      'aria-expanded',
      'false',
    )
  })

  it('keeps scores, uptime strip and SSL hidden until the row is opened', async () => {
    setup()
    expect(screen.queryByRole('region')).toBeNull()
    expect(screen.queryByText('40 days left', { exact: false })).toBeNull()
    expect(screen.queryByRole('group', { name: 'Scores' })).toBeNull()

    const toggle = screen.getByRole('button', { name: 'Show details of Shop' })
    toggle.focus()
    await userEvent.keyboard('{Enter}')
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
    const panel = within(screen.getByRole('region', { name: 'Shop' }))
    const scores = panel.getByRole('group', { name: 'Scores' })
    expect(scores).toHaveTextContent('Security82')
    expect(scores).toHaveTextContent('Speed61')
    expect(scores).toHaveTextContent('6 of 9 checks')
    expect(panel.getByRole('group', { name: 'Open issues' })).toHaveTextContent('1critical')
    expect(panel.getByRole('group', { name: 'Uptime, last 30 days' })).not.toHaveTextContent(
      'Not monitored yet',
    )
    expect(panel.getByRole('group', { name: 'SSL' })).toHaveTextContent('40 days left')

    await userEvent.click(toggle)
    expect(screen.queryByRole('region')).toBeNull()
  })

  it('shows 25 of 30 apps and loads the rest on Load more', async () => {
    setup(Array.from({ length: 30 }, (_, i) => summary(100 + i, `App${i}`)))
    expect(screen.getAllByTestId(/^app-row-/)).toHaveLength(25)
    expect(screen.getByText('Showing 25 of 30')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Load more' }))
    expect(screen.getAllByTestId(/^app-row-/)).toHaveLength(30)
    expect(screen.getByText('Showing 30 of 30')).toBeInTheDocument()
  })

  it('has no footer for a short list', () => {
    setup()
    expect(screen.queryByText(/^Showing/)).toBeNull()
    expect(screen.queryByRole('button', { name: 'Load more' })).toBeNull()
  })

  it('keeps a pending app as a row that offers Approve and does not open', async () => {
    setup()
    expect(screen.getByText('Docs')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /details of Docs/ })).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: /Approve/ }))
    expect(mutate).toHaveBeenCalledWith(3, expect.anything())
    expect(screen.getByRole('button', { name: /Reject/ })).toBeInTheDocument()
  })

  it('keeps top fixes and recent events around the list', () => {
    setup()
    const headings = screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent)
    expect(headings).toEqual(['Top fixes', 'Apps', 'Recent events'])
    expect(screen.getByText('Shop went down')).toBeInTheDocument()
  })

  it('loads as row-shaped skeletons and asks for a first app when there is none', () => {
    home = { isLoading: true }
    const { unmount } = render(
      <MemoryRouter>
        <HomePage />
      </MemoryRouter>,
    )
    expect(screen.getAllByLabelText('Loading').length).toBeGreaterThan(0)
    expect(screen.queryByTestId(/^app-row-/)).toBeNull()
    unmount()
    setup([])
    expect(screen.getByText('Add your first app')).toBeInTheDocument()
  })
})
