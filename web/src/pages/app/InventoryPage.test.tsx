// Tests for an app's Inventory: the lists in a second sidebar with counts, the open one in the address, the Dependencies table (columns, used in, threat
// cell, chips with real counts, search, Load more, the Latest column only once it has data), the
// no-footer rule, how-we-know cells, the empty state that names the report which fills a list, and
// Domains opening on the map with a Map / Table switch kept in the address (the map is stubbed),
// and new names marked New with their first-seen day and the All / New filter.
// Uses: vitest, @testing-library/react, InventoryPage, InventoryDependencies. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import InventoryPage from './InventoryPage'
import { licenceOf, usedIn } from './InventoryDependencies'

const empty = { stack: [], domains: [], endpoints: [], third_parties: [] }
let lists: unknown = { data: { dependencies: 0, ...empty } }
let deps: { data: { pages: unknown[] } | undefined; [key: string]: unknown }
const asked: [string, string][] = []

vi.mock('@/api/hooks-inventory', () => ({
  useInventoryLists: () => lists,
  useDataMap: () => ({ data: undefined }),
  useDependencies: (_id: number, q: string, filter: string) => {
    asked.push([q, filter])
    return deps
  },
}))
vi.mock('./AppLayout', () => ({ useAppContext: () => ({ id: 1, parent_id: null }) }))
vi.mock('./SurfaceMap', () => ({ SurfaceMap: () => <div data-testid="surface-map" /> }))
vi.mock('@/components/NewScanDialog', () => ({ NewScanButton: () => <button>New report</button> }))

const pack = (over: Record<string, unknown> = {}) => ({
  ecosystem: 'npm',
  name: 'react',
  version: '18.3.1',
  latest: '18.3.1',
  outdated: false,
  exposure: 'shipped',
  direct: true,
  licence: 'MIT',
  licence_from_registry: false,
  found_in: ['code'],
  threats: [],
  ...over,
})

const threat = (over: Record<string, unknown> = {}) => ({
  ref: 'GHSA-1',
  code: 'SF-THR-101',
  severity: 'critical',
  exploited: false,
  state: 'affects',
  fixed_version: '14.2.25',
  link: 'https://osv.dev/vulnerability/GHSA-1',
  ...over,
})

const page = (over: Record<string, unknown> = {}) => ({
  items: [pack()],
  total: 1,
  counts: { all: 642, threat: 3, outdated: 84, dev: 211 },
  latest_ready: true,
  code_scanned: true,
  ...over,
})

const show = (entry = '/apps/1/inventory') =>
  render(
    <MemoryRouter initialEntries={[entry]}>
      <InventoryPage />
    </MemoryRouter>,
  )

beforeEach(() => {
  asked.length = 0
  lists = { data: { dependencies: 642, ...empty } }
  deps = { data: { pages: [page()] }, hasNextPage: false, isFetchingNextPage: false }
})

const entry = (name: string | RegExp) =>
  within(screen.getByRole('navigation', { name: 'Inventory' })).getByRole('button', { name })

describe('second sidebar', () => {
  it('shows each list with its count', () => {
    lists = {
      data: {
        dependencies: 642,
        stack: [{ what: 'Framework', found: 'Next.js', how: 'Package list' }],
        domains: [],
        endpoints: [],
        third_parties: [],
      },
    }
    show()
    expect(entry('Dependencies 642')).toBeInTheDocument()
    expect(entry('Tech stack 1')).toBeInTheDocument()
    expect(entry('Domains 0')).toBeInTheDocument()
    expect(entry('API endpoints 0')).toBeInTheDocument()
    expect(entry('Third parties 0')).toBeInTheDocument()
  })

  it('opens the list in the address, and leaves AI and Routes out until a scan finds some', () => {
    show('/apps/1/inventory?tab=domains')
    expect(entry('Domains 0')).toHaveAttribute('aria-current', 'page')
    expect(entry('Dependencies 642')).not.toHaveAttribute('aria-current')
    expect(screen.queryByRole('button', { name: /^AI/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /^Routes/ })).toBeNull()
  })
})

describe('Dependencies', () => {
  it('has the approved columns and chips with their real counts', () => {
    show()
    const table = screen.getByRole('table', { name: 'Dependencies' })
    for (const name of ['Package', 'Version', 'Latest', 'Used in', 'Licence', 'Threat'])
      expect(within(table).getByRole('columnheader', { name })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'All 642' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Has a threat 3' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Outdated 84' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Dev only 211' })).toBeInTheDocument()
  })

  it('hides Latest and Outdated until the newest-version check has an answer', () => {
    deps = { data: { pages: [page({ latest_ready: false })] } }
    show()
    expect(screen.queryByRole('columnheader', { name: 'Latest' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Outdated/ })).not.toBeInTheDocument()
  })

  it('shows the newest version, up to date, or not known', () => {
    deps = {
      data: {
        pages: [
          page({
            items: [
              pack({ name: 'next', version: '14.2.20', latest: '15.1.6', outdated: true }),
              pack({ name: 'react' }),
              pack({ name: '@acme/private', latest: '' }),
            ],
            total: 3,
          }),
        ],
      },
    }
    show()
    expect(screen.getByText('15.1.6')).toBeInTheDocument()
    expect(screen.getByText('Up to date')).toBeInTheDocument()
    expect(screen.getByText('Not known')).toBeInTheDocument()
  })

  it('shows the worst threat with its code, severity and fixed version', () => {
    deps = {
      data: {
        pages: [
          page({
            items: [
              pack({
                name: 'next',
                threats: [threat(), threat({ ref: 'GHSA-2', severity: 'medium' })],
              }),
              pack({ name: 'qs', threats: [threat({ fixed_version: '' })] }),
              pack({ name: 'pg' }),
            ],
            total: 3,
          }),
        ],
      },
    }
    show()
    const row = screen.getByText('next').closest('tr') as HTMLElement
    expect(within(row).getByRole('link', { name: 'SF-THR-101' })).toBeInTheDocument()
    expect(row).toHaveTextContent('Critical')
    expect(row).toHaveTextContent('Fixed in 14.2.25')
    expect(row).toHaveTextContent('and 1 more')
    expect(screen.getByText('qs').closest('tr')).toHaveTextContent('No fix yet')
    expect(screen.getByText('pg').closest('tr')).toHaveTextContent('None')
  })

  it('searches and filters on the server', async () => {
    const user = userEvent.setup()
    show()
    await user.click(screen.getByRole('button', { name: 'Has a threat 3' }))
    expect(asked.at(-1)).toEqual(['', 'threat'])
    await user.type(screen.getByRole('searchbox', { name: 'Search dependencies' }), 'lod')
    await vi.waitFor(() => expect(asked.at(-1)).toEqual(['lod', 'threat']))
  })

  it('says how many show and loads more, with no footer sentence', async () => {
    const fetchNextPage = vi.fn()
    deps = {
      data: { pages: [page({ total: 642 })] },
      hasNextPage: true,
      isFetchingNextPage: false,
      fetchNextPage,
    }
    const user = userEvent.setup()
    show()
    expect(screen.getByText('Showing 1 of 642')).toBeInTheDocument()
    expect(screen.queryByText(/Read from the code scan/)).not.toBeInTheDocument()
    expect(screen.queryByText(/every hour/)).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Load more' }))
    expect(fetchNextPage).toHaveBeenCalled()
  })

  it('says when only the site was read', () => {
    deps = { data: { pages: [page({ code_scanned: false })] } }
    show()
    expect(screen.getByText(/only the libraries your pages load/)).toBeInTheDocument()
  })

  it('names the reports that fill an empty list', () => {
    deps = {
      data: {
        pages: [page({ items: [], total: 0, counts: { all: 0, threat: 0, outdated: 0, dev: 0 } })],
      },
    }
    show()
    expect(screen.getByText('No packages listed yet')).toBeInTheDocument()
    expect(screen.getByText(/code scan lists every package/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'New report' })).toBeInTheDocument()
  })

  it('says a search found nothing, keeping the search box', () => {
    deps = {
      data: {
        pages: [page({ items: [], total: 0, counts: { all: 3, threat: 0, outdated: 0, dev: 0 } })],
      },
    }
    show()
    expect(screen.getByText('No packages match.')).toBeInTheDocument()
    expect(screen.getByRole('searchbox', { name: 'Search dependencies' })).toBeInTheDocument()
  })
})

describe('used in', () => {
  it('reads shipped or dev, then direct or indirect when known', () => {
    expect(usedIn(pack() as never)).toBe('Shipped, direct')
    expect(usedIn(pack({ exposure: 'dev', direct: false }) as never)).toBe('Dev, indirect')
    expect(usedIn(pack({ direct: null }) as never)).toBe('Shipped')
    expect(usedIn(pack({ direct: null, found_in: ['site'] }) as never)).toBe(
      'Shipped, seen on the site',
    )
  })
})

describe('licence', () => {
  it('says where a licence came from, and never guesses one', () => {
    expect(licenceOf(pack() as never)).toBe('MIT')
    expect(licenceOf(pack({ licence_from_registry: true }) as never)).toBe('MIT (registry)')
    expect(licenceOf(pack({ licence: '' }) as never)).toBe('Not known')
  })
})

describe('the short lists', () => {
  const data = {
    dependencies: 0,
    stack: [{ what: 'Framework', found: 'Next.js 14', how: 'Package list' }],
    domains: [
      {
        address: 'cdn.shop.example',
        state: "Points at a name that doesn't exist",
        certificate: '',
        points_at: 'gone.example',
        through: '',
        how: 'Certificate logs',
        code: 'SF-SEC-309',
      },
    ],
    endpoints: [{ method: 'GET', path: '/api/cart', access: 'Not tested', found_in: 'JavaScript' }],
    third_parties: [
      {
        service: 'Metrics',
        what: 'Analytics',
        where: 'Every page',
        note: '',
        how: 'Page visit: 4 requests',
      },
    ],
  }

  it('says how we know, and what was not read', () => {
    lists = { data }
    show('/apps/1/inventory?tab=stack')
    expect(screen.getByRole('list', { name: 'Tech stack' })).toHaveTextContent('Package list')
  })

  it('shows a domain with its problem and leaves unread values marked', () => {
    lists = { data }
    show('/apps/1/inventory?tab=domains&view=table')
    const table = screen.getByRole('table', { name: 'Domains' })
    expect(within(table).getByRole('link', { name: 'SF-SEC-309' })).toBeInTheDocument()
    expect(table).toHaveTextContent('Not read')
    expect(table).toHaveTextContent('gone.example')
    expect(screen.queryByTestId('surface-map')).not.toBeInTheDocument()
  })

  const fresh = {
    ...data.domains[0],
    address: 'pay.shop.example',
    state: 'In certificate logs, not tested',
    code: '',
    first_seen: '2026-11-26T08:00:00Z',
    new: true,
  }

  it('marks new names with the day they were first seen, and filters them', async () => {
    lists = { data: { ...data, domains: [...data.domains, fresh] } }
    show('/apps/1/inventory?tab=domains&view=table')
    const table = screen.getByRole('table', { name: 'Domains' })
    const row = within(table).getByText('pay.shop.example').closest('tr') as HTMLElement
    expect(within(row).getByText('New')).toBeInTheDocument()
    expect(row).toHaveTextContent(/First seen .*2026/)
    const old = within(table).getByText('cdn.shop.example').closest('tr') as HTMLElement
    expect(within(old).queryByText('New')).not.toBeInTheDocument()
    const filter = screen.getByRole('group', { name: 'Show' })
    expect(within(filter).getByRole('button', { name: 'All 2' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    await userEvent.click(within(filter).getByRole('button', { name: 'New 1' }))
    const only = screen.getByRole('table', { name: 'Domains' })
    expect(only).toHaveTextContent('pay.shop.example')
    expect(only).not.toHaveTextContent('cdn.shop.example')
  })

  it('opens on the new names from the alert link, and has no filter without any', () => {
    lists = { data: { ...data, domains: [...data.domains, fresh] } }
    const first = show('/apps/1/inventory?tab=domains&view=table&show=new')
    expect(screen.getByRole('table', { name: 'Domains' })).not.toHaveTextContent('cdn.shop.example')
    first.unmount()
    lists = { data }
    show('/apps/1/inventory?tab=domains&view=table')
    expect(screen.queryByRole('group', { name: 'Show' })).not.toBeInTheDocument()
  })

  it('opens Domains on the map and switches to the table', async () => {
    lists = { data }
    show('/apps/1/inventory?tab=domains')
    expect(screen.getByTestId('surface-map')).toBeInTheDocument()
    expect(screen.queryByRole('table', { name: 'Domains' })).not.toBeInTheDocument()
    const view = screen.getByRole('group', { name: 'View' })
    expect(within(view).getByRole('button', { name: 'Map' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
    await userEvent.click(within(view).getByRole('button', { name: 'Table' }))
    expect(screen.getByRole('table', { name: 'Domains' })).toBeInTheDocument()
    expect(screen.queryByTestId('surface-map')).not.toBeInTheDocument()
    await userEvent.click(within(view).getByRole('button', { name: 'Map' }))
    expect(screen.getByTestId('surface-map')).toBeInTheDocument()
  })

  it('never carries one list’s Table view over to the other map', async () => {
    lists = { data }
    show('/apps/1/inventory?tab=domains&view=table')
    const pressed = (name: string) =>
      within(screen.getByRole('group', { name: 'View' })).getByRole('button', { name })
    expect(pressed('Table')).toHaveAttribute('aria-pressed', 'true')
    await userEvent.click(entry(/Third parties/))
    expect(pressed('Map')).toHaveAttribute('aria-pressed', 'true')
    await userEvent.click(pressed('Table'))
    await userEvent.click(entry(/Domains/))
    expect(pressed('Map')).toHaveAttribute('aria-pressed', 'true')
    expect(screen.getByTestId('surface-map')).toBeInTheDocument()
  })

  it('shows endpoints and third parties', () => {
    lists = { data }
    show('/apps/1/inventory?tab=endpoints')
    expect(screen.getByRole('table', { name: 'API endpoints' })).toHaveTextContent('/api/cart')
  })

  it('says couldn’t check, not an empty list, when the firewall blocked the visit', () => {
    const visit_block = {
      vendor: 'Vercel',
      kind: 'challenge',
      evidence: 'x-vercel-mitigated: challenge',
      at: '2026-11-11T02:00:00Z',
      last_good_at: '2026-11-09T02:00:00Z',
      text: "Couldn't check: Vercel's firewall blocked the visit.",
      fix: "Set the app's request header in App settings (on Vercel: Protection Bypass for Automation), or allow this server's address in the site's firewall.",
      settings: '/apps/1/settings#custom-header',
    }
    lists = {
      data: { dependencies: 0, ...empty, visit_block: { ...visit_block, last_good_at: null } },
    }
    const first = show('/apps/1/inventory?tab=endpoints')
    expect(screen.getByText(visit_block.text)).toBeInTheDocument()
    expect(screen.queryByText(/API calls your pages make/)).toBeNull()
    expect(screen.getByRole('link', { name: 'Open the setting' })).toHaveAttribute(
      'href',
      '/apps/1/settings#custom-header',
    )
    first.unmount()
    // With an earlier visit that got through, its rows stay and the notice says how old they are.
    lists = { data: { ...data, visit_block } }
    show('/apps/1/inventory?tab=endpoints')
    expect(screen.getByRole('table', { name: 'API endpoints' })).toHaveTextContent('/api/cart')
    expect(screen.getByText(/from the last visit that got through/)).toBeInTheDocument()
  })

  it('marks an endpoint read from the repo', () => {
    const repo = {
      method: 'DELETE',
      path: '/api/admin/purge',
      access: 'Not tested',
      found_in: 'From the repo',
    }
    lists = { data: { ...data, endpoints: [...data.endpoints, repo] } }
    show('/apps/1/inventory?tab=endpoints')
    expect(screen.getByRole('row', { name: /\/api\/admin\/purge/ })).toHaveTextContent(
      'From the repo',
    )
  })

  it('says which report fills each empty list', () => {
    for (const [tab, words] of [
      ['stack', /Any report fills this/],
      ['domains&view=table', /attack surface check/],
      ['endpoints', /API calls your pages make/],
      ['third-parties&view=table', /outside company/],
    ] as const) {
      const { unmount } = show(`/apps/1/inventory?tab=${tab}`)
      expect(screen.getByText(words)).toBeInTheDocument()
      unmount()
    }
  })
})
