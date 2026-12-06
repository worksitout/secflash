// Tests for Find your apps on the Cloud page: only what isn't added yet is listed, across the
// connected accounts; nothing is sent until an address is ticked; the ticked ones go with the
// picked project; one line by the button says what adding starts; a refused address says why on
// its own row; servers are listed with a link, not
// a checkbox; a member sees the list and can't add (all on the Hosting accounts list); and the
// unread parts of a check are named on the account's own card.
// Uses: vitest, @testing-library/react, FindApps, CloudPage, AdminOnly, lib/project.
// Used by: `pnpm test`.
import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { CloudProvider, FoundEntry } from '@/api/hooks-cloud'
import { RoleContext } from '@/components/AdminOnly'
import { ProjectProvider } from '@/lib/project'
import { CloudPage } from './CloudPage'
import { foundRows, NEXT } from './FindApps'
import { overviewOf } from './overviewFixture'
import { pickOption } from '@/test/select'

const mutate = vi.fn()
let rows: CloudProvider[] = []

vi.mock('@/api/hooks-cloud', () => ({
  useCloud: () => ({ data: rows, isLoading: false }),
  useRunCloudCheck: () => ({ mutate: vi.fn(), isPending: false }),
  useCloudCheckWait: () => ({ waiting: false, wait: vi.fn() }),
  useRepoScans: () => ({ isLoading: false, data: [] }),
  cloudStamp: () => '',
  useCloudOverview: () => ({ isLoading: false, data: overviewOf(rows) }),
  useImportFound: () => ({ mutate, isPending: false }),
}))
vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => ({
    data: [
      { id: 1, name: 'My apps', app_count: 2, created_at: '' },
      { id: 2, name: 'Store', app_count: 0, created_at: '' },
    ],
  }),
}))
vi.mock('sonner', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn() } }))

const entry = (address: string, over: Partial<FoundEntry> = {}): FoundEntry => ({
  kind: 'app',
  name: 'shop',
  address,
  added: false,
  ...over,
})

const provider = (over: Partial<CloudProvider>): CloudProvider => ({
  provider: 'vercel',
  name: 'Vercel',
  connected: true,
  status: 'done',
  error: '',
  checked_at: '2026-11-06T10:00:00Z',
  findings: [],
  ...over,
})

/** The Cloud page on its Hosting accounts list, or on one account. */
function show(admin = true, at = '/cloud?part=accounts') {
  return render(
    <MemoryRouter initialEntries={[at]}>
      <ProjectProvider>
        <RoleContext.Provider value={admin}>
          <CloudPage />
        </RoleContext.Provider>
      </ProjectProvider>
    </MemoryRouter>,
  )
}

const card = () => within(screen.getByRole('region', { name: 'Find your apps' }))

beforeEach(() => {
  localStorage.clear()
  mutate.mockReset()
  rows = [
    provider({
      found: [
        entry('https://shop.example'),
        entry('https://docs.example', { name: 'docs' }),
        entry('https://old.example', { added: true }),
      ],
    }),
    provider({
      provider: 'hetzner',
      name: 'Hetzner Cloud',
      found: [entry('203.0.113.5', { kind: 'server', name: 'box' })],
    }),
  ]
})
afterEach(cleanup)

describe('Find your apps', () => {
  it('shows 25 addresses of a long list, then more', async () => {
    const found = Array.from({ length: 27 }, (_, n) => entry(`https://app${n + 1}.example`))
    rows = [provider({ found })]
    show()
    expect(card().getByText('Showing 25 of 27')).toBeInTheDocument()
    expect(card().queryByText('https://app26.example')).toBeNull()
    await userEvent.click(card().getByRole('button', { name: 'Load more' }))
    expect(card().getByText('https://app27.example')).toBeInTheDocument()
  })

  it('lists only what is left to add, and nothing from an account that is not connected', () => {
    const off = provider({ provider: 'supabase', connected: false, found: [entry('https://x.y')] })
    expect(foundRows([...rows, off]).map((r) => [r.address, r.providerName])).toEqual([
      ['https://shop.example', 'Vercel'],
      ['https://docs.example', 'Vercel'],
      ['203.0.113.5', 'Hetzner Cloud'],
    ])
  })

  it('shows no card when everything is added', () => {
    rows = [provider({ found: [entry('https://old.example', { added: true })] })]
    show()
    expect(screen.queryByRole('region', { name: 'Find your apps' })).toBeNull()
  })

  it('adds nothing until an address is ticked, then sends the ticked ones', async () => {
    const user = userEvent.setup()
    show()
    const add = card().getByRole('button', { name: 'Add app' })
    expect(add).toBeDisabled()
    expect(card().queryByText('https://old.example')).toBeNull()
    await user.click(card().getByRole('checkbox', { name: 'https://docs.example' }))
    await pickOption(user, card().getByRole('combobox', { name: 'Project' }), 'Store')
    await user.click(add)
    expect(mutate).toHaveBeenCalledWith(
      { items: [{ provider: 'vercel', address: 'https://docs.example' }], projectId: 2 },
      expect.anything(),
    )
  })

  it('counts the ticked apps on the button', async () => {
    const user = userEvent.setup()
    show()
    for (const box of card().getAllByRole('checkbox')) await user.click(box)
    expect(card().getByRole('button', { name: 'Add 2 apps' })).toBeEnabled()
  })

  it('says beside the button what adding starts', () => {
    show()
    expect(card().getByRole('button', { name: 'Add app' })).toHaveAccessibleDescription(NEXT)
  })

  it('says why an address was refused, on its own row', async () => {
    mutate.mockImplementation((_, { onSuccess }) =>
      onSuccess([
        { provider: 'vercel', address: 'https://shop.example', app_id: 7, error: '' },
        {
          provider: 'vercel',
          address: 'https://docs.example',
          app_id: null,
          error: 'This plan allows 1 app.',
        },
      ]),
    )
    const user = userEvent.setup()
    show()
    for (const box of card().getAllByRole('checkbox')) await user.click(box)
    await user.click(card().getByRole('button', { name: 'Add 2 apps' }))
    const refused = card().getByRole('alert')
    expect(refused).toHaveTextContent('This plan allows 1 app.')
    expect(refused.closest('li')).toHaveTextContent('https://docs.example')
    expect(card().getByRole('button', { name: 'Add app' })).toBeDisabled()
  })

  it('lists servers with a link to the Servers page and no checkbox', () => {
    show()
    const servers = within(card().getByRole('list', { name: 'Servers found' }))
    expect(servers.getByText('203.0.113.5')).toHaveClass('font-mono')
    expect(servers.queryByRole('checkbox')).toBeNull()
    expect(card().getByRole('link', { name: 'Add on the Servers page' })).toHaveAttribute(
      'href',
      '/servers',
    )
  })

  it('shows a member the list without a way to add', () => {
    show(false)
    expect(card().getByText('https://shop.example')).toBeInTheDocument()
    expect(card().queryByRole('checkbox')).toBeNull()
    expect(card().queryByRole('button', { name: /Add/ })).toBeNull()
    expect(card().getByText('Admins only')).toBeInTheDocument()
  })
})

describe('parts of a check that were not read', () => {
  it('names a missing permission apart from a part that failed', () => {
    rows = [
      provider({
        skipped: [
          { check: 'Leaked tokens', needs: 'a token made under your own account' },
          { check: 'Firewall', needs: '' },
        ],
      }),
    ]
    show(true, '/cloud?part=accounts&account=vercel')
    const vercel = within(screen.getByRole('region', { name: 'Vercel' }))
    expect(
      vercel.getByText(/Needs more permission: Leaked tokens \(a token made under your own/),
    ).toBeInTheDocument()
    expect(vercel.getByText('Couldn’t read this time: Firewall.')).toBeInTheDocument()
  })

  it('offers no token link when nothing lacks a permission', () => {
    rows = [provider({ skipped: [{ check: 'Firewall', needs: '' }] })]
    show(true, '/cloud?part=accounts&account=vercel')
    const vercel = within(screen.getByRole('region', { name: 'Vercel' }))
    expect(vercel.queryByText(/Needs more permission/)).toBeNull()
    expect(vercel.queryByRole('link', { name: 'Update the token' })).toBeNull()
  })
})
