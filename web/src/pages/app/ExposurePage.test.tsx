// Tests for the Exposure page: score, Yes / Not checked rows, the obfuscated-files note, the
// revealed API calls and routes, the plan in order and Copy fix prompt, the search over the plan,
// and the blocked-visit state (couldn't check, with the way out).
// Uses: vitest, @testing-library/react, ExposurePage (API hooks mocked). Used by: `pnpm test`.
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import ExposurePage from './ExposurePage'

const data = {
  app_id: 1,
  score: 62,
  checked: true,
  framework: 'Vite',
  gives_away: [
    { key: 'source', label: 'Your source code', exposed: true },
    { key: 'routes', label: 'Hidden routes', exposed: false },
    { key: 'docs', label: 'API docs', exposed: null },
  ] as { key: string; label: string; exposed: boolean | null; note?: string | null }[],
  unreadable_files: [] as string[],
  endpoints: [
    {
      method: 'POST',
      url: '/api/admin/users/{x}',
      file: 'https://shop.test/assets/admin-1a2B3c4D.js',
    },
  ],
  routes: [{ path: '/admin/users', file: 'https://shop.test/assets/index-9z8Y7x6W.js' }],
  plan: [
    {
      id: 11,
      check_id: 're_static',
      severity: 'critical',
      weight: 40,
      title: 'Public source map',
      location: '/app.js.map',
      summary: 'Sum A',
      fix: 'Line 1\nLine 2',
      fix_prompt: 'PROMPT A',
    },
    {
      id: 12,
      check_id: 're_probe',
      severity: 'medium',
      weight: 10,
      title: 'Stack trace',
      location: '/err',
      summary: 'Sum B',
      fix: 'Fix B',
      fix_prompt: 'PROMPT B',
    },
  ],
}

const BLOCK = {
  vendor: 'Vercel',
  kind: 'challenge',
  evidence: 'x-vercel-mitigated: challenge',
  at: '2026-11-11T02:00:00Z',
  last_good_at: '2026-11-09T02:00:00Z',
  text: "Couldn't check: Vercel's firewall blocked the visit.",
  fix: "Set the app's request header in App settings (on Vercel: Protection Bypass for Automation), or allow this server's address in the site's firewall.",
  settings: '/apps/1/settings#custom-header',
}

vi.mock('@/api/hooks', () => ({ useReExposure: () => ({ isLoading: false, data }) }))
vi.mock('@/components/NewScanDialog', () => ({ NewScanButton: () => <button>New scan</button> }))
vi.mock('./AppLayout', () => ({
  useAppContext: () => ({ id: 1, status: 'active', url: 'https://shop.test' }),
}))

describe('ExposurePage', () => {
  it('shows the score, giveaways and the plan in order', () => {
    render(
      <MemoryRouter>
        <ExposurePage />
      </MemoryRouter>,
    )
    expect(screen.getByTestId('re-score')).toHaveTextContent('62')
    expect(screen.getByText('Built with Vite')).toBeInTheDocument()
    expect(screen.getByText('Yes')).toBeInTheDocument()
    expect(screen.getByText('Not checked')).toBeInTheDocument()
    const items = screen.getAllByRole('listitem').filter((li) => within(li).queryByRole('heading'))
    expect(items.map((li) => within(li).getByRole('heading').textContent)).toEqual([
      'Public source map',
      'Stack trace',
    ])
  })

  it('says which checks obfuscated files kept from running', () => {
    data.unreadable_files = ['https://shop.test/a.js', 'https://shop.test/b.js']
    data.gives_away.push({ key: 'keys', label: 'Secret keys', exposed: null, note: 'Obfuscated' })
    render(
      <MemoryRouter>
        <ExposurePage />
      </MemoryRouter>,
    )
    expect(screen.getByTestId('re-unreadable')).toHaveTextContent('2 scripts are obfuscated')
    expect(screen.getByText("Couldn't check")).toHaveAttribute('title', 'Obfuscated')
    data.unreadable_files = []
    data.gives_away.pop()
  })

  it('lists the API calls and routes the JavaScript reveals', () => {
    render(
      <MemoryRouter>
        <ExposurePage />
      </MemoryRouter>,
    )
    const card = screen.getByTestId('re-revealed')
    expect(within(card).getByText('/api/admin/users/{x}')).toBeInTheDocument()
    expect(within(card).getByText('admin-1a2B3c4D.js')).toBeInTheDocument()
    expect(within(card).getByText('/admin/users')).toBeInTheDocument()
  })

  it('copies the fix prompt', async () => {
    const user = userEvent.setup()
    const write = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue()
    render(
      <MemoryRouter>
        <ExposurePage />
      </MemoryRouter>,
    )
    await user.click(screen.getAllByRole('button', { name: /Copy fix prompt/ })[1])
    expect(write).toHaveBeenCalledWith('PROMPT B')
  })

  it('filters the fix plan by title or location and says how many match', async () => {
    render(
      <MemoryRouter>
        <ExposurePage />
      </MemoryRouter>,
    )
    const box = screen.getByRole('searchbox', { name: 'Search issues' })
    await userEvent.type(box, '/err')
    // The box reports after a short typing pause.
    await waitFor(() => expect(screen.queryByText('Public source map')).toBeNull())
    expect(screen.getByText('Stack trace')).toBeInTheDocument()
    expect(screen.getByText('1 of 2 issues match')).toBeInTheDocument()
    await userEvent.clear(box)
    await userEvent.type(box, 'nothing like it')
    expect(await screen.findByText(/No issue matches/)).toBeInTheDocument()
  })

  it('says couldn’t check, never No, when the site’s firewall blocked the visit', () => {
    const blocked = data as typeof data & { blocked?: unknown }
    blocked.blocked = BLOCK
    blocked.gives_away = [
      { key: 'source', label: 'Your source code', exposed: true },
      { key: 'routes', label: 'Hidden routes', exposed: null, note: 'The firewall blocked it' },
    ]
    render(
      <MemoryRouter>
        <ExposurePage />
      </MemoryRouter>,
    )
    expect(screen.getByText(BLOCK.text)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open the setting' })).toHaveAttribute(
      'href',
      '/apps/1/settings#custom-header',
    )
    expect(screen.getByText(/from the last visit that got through/)).toBeInTheDocument()
    expect(screen.getByText("Couldn't check")).toBeInTheDocument()
    expect(screen.queryByText('No')).toBeNull()
  })
})
