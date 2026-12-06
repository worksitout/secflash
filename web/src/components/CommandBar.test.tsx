// Tests for the Ctrl+K command bar: the shortcut and the sidebar button open it as a dialog with a
// combobox and a listbox; arrow keys and Enter jump to the picked place; typing finds an app's
// pages, Settings sections and issues by SF code (asked of the server); actions offer New report
// and Add app, and Send test alert only to admins; a recent report opens its report page; the docs
// keep their own Ctrl+K.
// Uses: vitest, @testing-library/react, CommandBar, lib/commandItems. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router'
import { CommandBarButton, CommandBarProvider } from '@/components/CommandBar'
import { ShellContext } from '@/components/ShellContext'
import { appPageCommands } from '@/lib/commandItems'

// jsdom has neither; cmdk scrolls the picked row into view and watches the list's size.
Element.prototype.scrollIntoView ??= () => undefined
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver

const APPS = [
  { id: 1, name: 'Shop', host: 'shop.example', repo: 'me/shop', status: 'active' },
  { id: 2, name: 'Blog', host: 'blog.example', repo: null, status: 'active' },
]
let admin = true
const get = vi.fn()
vi.mock('@/api/client', async () => {
  const real = await vi.importActual<typeof import('@/api/client')>('@/api/client')
  return { ...real, api: { GET: (...a: unknown[]) => get(...a) } }
})
vi.mock('@/api/hooks', () => ({
  useApps: () => ({ data: APPS }),
  useMe: () => ({ data: { is_admin: admin } }),
  useScans: () => ({
    data: [{ id: 41, app_name: 'Shop', kind: 'custom', status: 'done', summary: {} }],
  }),
}))
vi.mock('@/api/hooks-alerts', () => ({ useSendTestAlert: () => ({ mutate: vi.fn() }) }))
vi.mock('@/components/NewScanDialog', () => ({ NewScanDialog: () => null }))
vi.mock('@/components/AddAppDialog', () => ({ AddAppDialog: () => null }))

const ISSUE = {
  id: 9,
  title: 'CSP allows inline scripts',
  code: 'SF-SEC-104',
  app_name: 'Shop',
  location: 'https://shop.example/',
}

function Where() {
  return <div data-testid="where">{useLocation().pathname}</div>
}

function setup(path = '/', appId: number | null = null) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>
        <ShellContext.Provider value={{ appId }}>
          <CommandBarProvider>
            <CommandBarButton />
            <Routes>
              <Route path="*" element={<Where />} />
            </Routes>
          </CommandBarProvider>
        </ShellContext.Provider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  admin = true
  get.mockReset()
  get.mockImplementation(async (_path: string, opts: { params: { query: { q?: string } } }) => ({
    data: { items: opts.params.query.q ? [ISSUE] : [], total: 0, by_severity: {} },
    response: new Response(null, { status: 200 }),
  }))
})

describe('command bar', { timeout: 20_000 }, () => {
  it('lists the ten sidebar pages, the Security sections that were pages (Code only with a repo), then the two maps', () => {
    const withRepo = appPageCommands(APPS[0] as never)
    expect(withRepo.map((c) => c.label)).toEqual([
      'Overview',
      'Reports',
      'Visuals',
      'Security',
      'Exposure',
      'Speed',
      'Email and domain',
      'Uptime and SSL',
      'Inventory',
      'App settings',
      'Privacy and scripts',
      'Code',
      'Visitor data map',
      'Attack surface map',
    ])
    expect(withRepo.find((c) => c.label === 'Visitor data map')?.to).toMatch(
      /\/inventory\?tab=third-parties&view=map$/,
    )
    expect(withRepo.find((c) => c.label === 'Attack surface map')?.to).toBe(
      '/apps/1/inventory?tab=domains&view=map',
    )
    expect(withRepo.find((c) => c.label === 'Code')?.to).toMatch(/\/security#code$/)
    expect(withRepo.find((c) => c.label === 'Privacy and scripts')?.to).toMatch(
      /\/security#privacy-scripts$/,
    )
    expect(appPageCommands(APPS[1] as never).map((c) => c.label)).not.toContain('Code')
  })

  it('opens with Ctrl+K as a dialog with a combobox and a listbox', async () => {
    const user = userEvent.setup()
    setup()
    expect(screen.queryByRole('dialog')).toBeNull()
    await user.keyboard('{Control>}k{/Control}')
    expect(await screen.findByRole('dialog')).toBeInTheDocument()
    expect(screen.getByRole('combobox')).toHaveFocus()
    expect(screen.getByRole('listbox')).toBeInTheDocument()
    expect(screen.getByRole('option', { name: /New report/ })).toBeInTheDocument()
    expect(screen.getByRole('option', { name: /Add app/ })).toBeInTheDocument()
    expect(screen.getByRole('option', { name: /Send test alert/ })).toBeInTheDocument()
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('opens from the sidebar button and jumps with the keyboard', async () => {
    const user = userEvent.setup()
    setup()
    await user.click(screen.getByRole('button', { name: /Search/ }))
    await user.type(screen.getByRole('combobox'), 'blog uptime')
    await user.keyboard('{Enter}')
    await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent('/apps/2/uptime'))
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('finds issues by SF code on the server and Settings sections', async () => {
    const user = userEvent.setup()
    setup()
    await user.keyboard('{Control>}k{/Control}')
    await user.type(screen.getByRole('combobox'), 'SF-SEC-104')
    const issue = await screen.findByRole('option', { name: /CSP allows inline scripts/ })
    // Typing pauses decide when it asks, so a slow run may ask for a shorter text first.
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith(
        '/api/issues',
        expect.objectContaining({
          params: { query: expect.objectContaining({ q: 'SF-SEC-104' }) },
        }),
      ),
    )
    await user.click(issue)
    expect(screen.getByTestId('where')).toHaveTextContent('/issues/9')
    await user.keyboard('{Control>}k{/Control}')
    await user.type(screen.getByRole('combobox'), 'integrations')
    expect(await screen.findByRole('option', { name: /Integrations/ })).toBeInTheDocument()
  })

  it('shows the current app first and keeps the test alert for admins', async () => {
    admin = false
    const user = userEvent.setup()
    setup('/apps/1/overview', 1)
    await user.keyboard('{Control>}k{/Control}')
    expect(screen.getByRole('group', { name: 'Shop' })).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: /Send test alert/ })).toBeNull()
    // Recent reports open the report page, finished or still running.
    await user.click(screen.getByRole('option', { name: /Report #41: Shop/ }))
    expect(screen.getByTestId('where')).toHaveTextContent('/reports/41')
  })

  it('leaves Ctrl+K to the docs search inside the docs', async () => {
    const user = userEvent.setup()
    setup('/docs/scope')
    await user.keyboard('{Control>}k{/Control}')
    expect(screen.queryByRole('dialog')).toBeNull()
  })
})
