// Tests for Inventory's Routes and AI lists and the Health column: their two entries show once a code
// scan found something for them; Routes has its figures, reach by part, reasons, the test login
// link and a table with filter chips; AI lists each section with tags and the new marks; the Health
// column and the Low health chip show only while the lookup has answers. Data from the demo.
// Uses: vitest, @testing-library/react, InventoryPage, InventoryRoutes, InventoryAi,
// InventoryDependencies, demo/fixtures. Used by: `pnpm test`.
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { dependenciesOf } from '@/demo/fixtures/inventory'
import { aiOf, routesOf } from '@/demo/fixtures/inventoryExtras'
import { API, SHOP } from '@/demo/fixtures/world'
import InventoryPage from './InventoryPage'
import { healthTone } from './InventoryDependencies'

const empty = { stack: [], domains: [], endpoints: [], third_parties: [] }
let lists: unknown
let deps: unknown

vi.mock('@/api/hooks-inventory', () => ({
  useInventoryLists: () => lists,
  useDataMap: () => ({ data: undefined }),
  useDependencies: () => deps,
}))
vi.mock('@/api/hooks-inventory-extras', () => ({
  useRouteCoverage: () => ({ data: routesOf(API) }),
  useAiInventory: () => ({ data: aiOf(SHOP) }),
}))
vi.mock('@/api/hooks', () => ({
  useIssues: () => ({ data: { items: [] }, isLoading: false }),
}))
vi.mock('./AppLayout', () => ({ useAppContext: () => ({ id: 1, parent_id: null }) }))
vi.mock('./SurfaceMap', () => ({ SurfaceMap: () => <div data-testid="surface-map" /> }))
vi.mock('@/components/NewScanDialog', () => ({ NewScanButton: () => <button>New report</button> }))

const show = (entry = '/apps/1/inventory') =>
  render(
    <MemoryRouter initialEntries={[entry]}>
      <InventoryPage />
    </MemoryRouter>,
  )

beforeEach(() => {
  lists = { data: { dependencies: 10, ...empty, routes: 14, ai: 16 } }
  deps = {
    data: { pages: [dependenciesOf(SHOP, new URLSearchParams())] },
    hasNextPage: false,
    isFetchingNextPage: false,
  }
})

const nav = () => within(screen.getByRole('navigation', { name: 'Inventory' }))

describe('second sidebar', () => {
  it('shows AI and Routes in the approved places when a code scan found them', () => {
    show()
    const names = nav()
      .getAllByRole('button')
      .map((t) => t.textContent)
    expect(names).toEqual([
      'Dependencies 10',
      'Tech stack 0',
      'AI 16',
      'Domains 0',
      'API endpoints 0',
      'Routes 14',
      'Third parties 0',
    ])
  })

  it('leaves them out with nothing to show', () => {
    lists = { data: { dependencies: 10, ...empty, routes: 0, ai: 0 } }
    show('/apps/1/inventory?tab=routes')
    expect(nav().queryByRole('button', { name: /Routes/ })).not.toBeInTheDocument()
    expect(nav().queryByRole('button', { name: /^AI/ })).not.toBeInTheDocument()
    expect(nav().getByRole('button', { name: 'Dependencies 10' })).toHaveAttribute(
      'aria-current',
      'page',
    )
  })
})

describe('Routes', () => {
  it('has the figures, the reach by part and why routes were not reached', () => {
    show('/apps/1/inventory?tab=routes')
    expect(screen.getByText('Routes in the code')).toBeInTheDocument()
    expect(screen.getAllByText('Not in openapi.json').length).toBeGreaterThan(0)
    expect(screen.getByText('Reached, by part of the app')).toBeInTheDocument()
    expect(screen.getByRole('meter', { name: '/v1/products reached' })).toHaveAttribute(
      'aria-valuenow',
      '2',
    )
    expect(screen.getByText('Why 5 routes were not reached')).toBeInTheDocument()
    expect(screen.getByText('Need a login')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Add a test login in App settings' })).toHaveAttribute(
      'href',
      '/apps/1/settings#test-login',
    )
  })

  it('lists the routes with parameters, place, scan result and the openapi.json column', () => {
    show('/apps/1/inventory?tab=routes')
    const table = screen.getByRole('table', { name: 'Routes' })
    for (const name of ['Route', 'Parameters', 'In the code', 'Scan', 'openapi.json'])
      expect(within(table).getByRole('columnheader', { name })).toBeInTheDocument()
    const refund = within(table).getByText('/v1/orders/:orderId/refund').closest('tr')!
    expect(within(refund).getByText('path: orderId · body: reason, amount')).toBeInTheDocument()
    expect(within(refund).getByText('src/routes/orders.js:87')).toBeInTheDocument()
    expect(within(refund).getByText('Not reached')).toBeInTheDocument()
    expect(within(refund).getByText('Needs a login')).toBeInTheDocument()
    expect(within(refund).getByText('Missing')).toBeInTheDocument()
    const only = within(table).getByText('/v2/products/search').closest('tr')!
    expect(within(only).getByText('Not in the code')).toBeInTheDocument()
    expect(within(only).getByText('Answered 404')).toBeInTheDocument()
    expect(within(only).getByText('Only here')).toBeInTheDocument()
  })

  it('filters with the chips and searches by path', async () => {
    show('/apps/1/inventory?tab=routes')
    await userEvent.click(screen.getByRole('button', { name: 'Not reached 5' }))
    const table = screen.getByRole('table', { name: 'Routes' })
    expect(within(table).queryByText('/health')).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Only in openapi.json 1' }))
    expect(within(screen.getByRole('table', { name: 'Routes' })).getAllByRole('row')).toHaveLength(
      2,
    )
    await userEvent.click(screen.getByRole('button', { name: 'All 14' }))
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search routes' }), 'cart')
    await waitFor(() =>
      expect(
        within(screen.getByRole('table', { name: 'Routes' })).getAllByRole('row'),
      ).toHaveLength(3),
    )
  })
})

describe('AI', () => {
  it('lists each kind with tags only where the code shows them', () => {
    show('/apps/1/inventory?tab=ai')
    const list = screen.getByRole('list', { name: 'AI in the code' })
    for (const name of ['AI SDKs', 'Models', 'Agent frameworks', 'Agent tools', 'MCP servers'])
      expect(within(list).getByRole('listitem', { name })).toBeInTheDocument()
    const tools = within(list).getByRole('listitem', { name: 'Agent tools' })
    const refund = within(tools).getByText('issueRefund').closest('li')!
    expect(within(refund).getByText('Changes data')).toBeInTheDocument()
    expect(within(refund).getByText('Money')).toBeInTheDocument()
    const search = within(tools).getByText('searchProducts').closest('li')!
    expect(within(search).queryByText('Personal data')).not.toBeInTheDocument()
    expect(within(list).getByText('set when the app starts')).toBeInTheDocument()
    expect(
      within(list).getByText('1 agent: support, in src/agents/support/graph.ts'),
    ).toBeInTheDocument()
    expect(screen.getByText('New since the last scan:')).toBeInTheDocument()
    expect(within(list).getAllByText('New')).toHaveLength(2)
  })
})

describe('Health column', () => {
  it('shows the score, its words and the Low health chip while the lookup has answers', () => {
    show()
    const table = screen.getByRole('table', { name: 'Dependencies' })
    expect(within(table).getByRole('columnheader', { name: 'Health' })).toBeInTheDocument()
    const pg = within(table).getByText('pg').closest('tr')!
    expect(within(pg).getByText('6.2')).toBeInTheDocument()
    expect(within(pg).getByText('Releases not signed · branch not protected')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Low health 1' })).toBeInTheDocument()
    expect(
      screen.getByText(/Health from OpenSSF Scorecard, 0 to 10, looked up/),
    ).toBeInTheDocument()
  })

  it('stays hidden while the lookup is off', () => {
    deps = {
      data: { pages: [{ ...dependenciesOf(SHOP, new URLSearchParams()), health_ready: false }] },
      hasNextPage: false,
      isFetchingNextPage: false,
    }
    show()
    const table = screen.getByRole('table', { name: 'Dependencies' })
    expect(within(table).queryByRole('columnheader', { name: 'Health' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Low health/ })).not.toBeInTheDocument()
  })

  it('colours a score like the mockup', () => {
    expect(healthTone(8.9)).toBe('ok')
    expect(healthTone(5.1)).toBe('medium')
    expect(healthTone(3.4)).toBe('critical')
  })
})
