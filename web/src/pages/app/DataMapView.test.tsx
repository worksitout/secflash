// Tests for the visitor data map on Inventory → Third parties: the Map / Table switch, no visit yet,
// no third parties, an unknown company, a flagged flow and the "Needs a look" filter, each consent
// filter, no consent banner, and the pop-up behind a box. The map is the demo shop's.
// Uses: vitest, @testing-library/react, ThirdParties, demo/fixtures/dataMap. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { DataMap } from '@/api/hooks-inventory'
import { dataMapOf } from '@/demo/fixtures/dataMap'
import { ThirdParties } from './ThirdParties'

const SHOP = dataMapOf(1)
let map: { data?: DataMap; isError?: boolean } = { data: SHOP }

vi.mock('@/api/hooks-inventory', () => ({ useDataMap: () => map }))
vi.mock('@/api/hooks', () => ({ useIssues: () => ({ data: { items: [] } }) }))
vi.mock('@/components/NewScanDialog', () => ({ NewScanButton: () => <button>New report</button> }))

const ROW = {
  service: 'Google',
  what: 'Analytics',
  where: 'Every page',
  note: '',
  how: 'Page visit: 14 requests',
  data: 'Visitor ID, IP address',
}

const show = (entry = '/apps/1/inventory?tab=third-parties') =>
  render(
    <MemoryRouter initialEntries={[entry]}>
      <ThirdParties appId={1} rows={[ROW]} />
    </MemoryRouter>,
  )

const box = (id: string) => document.querySelector(`[data-map-node="${id}"]`) as HTMLElement | null
const chip = (name: RegExp) => screen.getByRole('button', { name })

beforeEach(() => {
  map = { data: SHOP }
})

describe('the Map / Table switch', () => {
  it('opens on the map and keeps the table one click away', async () => {
    show()
    expect(screen.getByRole('group', { name: 'Visitor data map' })).toBeInTheDocument()
    expect(chip(/^Map$/)).toHaveAttribute('aria-pressed', 'true')
    await userEvent.click(chip(/^Table$/))
    const table = screen.getByRole('table', { name: 'Third parties' })
    expect(table).toHaveTextContent('Data it gets')
    expect(table).toHaveTextContent('Visitor ID, IP address')
    expect(screen.queryByRole('group', { name: 'Visitor data map' })).not.toBeInTheDocument()
  })

  it('reads the view from the address', () => {
    show('/apps/1/inventory?tab=third-parties&view=table')
    expect(screen.getByRole('table', { name: 'Third parties' })).toBeInTheDocument()
  })
})

describe('states', () => {
  it('says so when no page visit has drawn a map yet', () => {
    map = { data: dataMapOf(2) }
    show()
    expect(screen.getByText('No data map yet')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'New report' })).toBeInTheDocument()
    expect(chip(/^Table$/)).toBeInTheDocument()
  })

  it('says so when the pages talk to no other company', () => {
    map = { data: { ...SHOP, senders: [], destinations: [], flows: [], consent: null } }
    show()
    expect(screen.getByText('Your pages sent nothing to other companies.')).toBeInTheDocument()
    expect(screen.getByText(/No consent banner found\./)).toBeInTheDocument()
    expect(screen.queryByRole('group', { name: 'Consent' })).not.toBeInTheDocument()
  })

  it('shows an unknown address as itself, with an empty logo tile', () => {
    show()
    const unknown = box('dest:host:t.px-collect.example') as HTMLElement
    expect(unknown).toHaveTextContent('t.px-collect.example')
    expect(unknown).toHaveTextContent('Unknown company')
    expect(within(unknown).getByTestId('logo')).toBeEmptyDOMElement()
    const known = box('dest:tool:ga4') as HTMLElement
    expect(within(known).getByRole('img', { name: 'Google Analytics logo' })).toBeInTheDocument()
  })

  it('marks what needs a look and can dim the rest', async () => {
    show()
    const ga = box('dest:tool:ga4') as HTMLElement
    expect(ga.querySelector('[data-tone="warning"]')).toHaveTextContent('Needs a look')
    const fonts = box('dest:company:Google Fonts') as HTMLElement
    expect(fonts.querySelector('[data-tone]')).toBeNull()
    expect(fonts).not.toHaveAttribute('data-dimmed')
    const filter = within(screen.getByRole('group', { name: 'Show' }))
    await userEvent.click(filter.getByRole('button', { name: /^Needs a look/ }))
    expect(fonts).toHaveAttribute('data-dimmed')
    expect(ga).not.toHaveAttribute('data-dimmed')
  })
})

describe('the consent filter', () => {
  it('shows what each phase sent', async () => {
    show()
    // Before any choice: the ad pixel hasn't loaded, the unknown tracker has.
    expect(chip(/^Before any choice/)).toHaveAttribute('aria-pressed', 'true')
    expect(box('dest:tool:meta_pixel')).toBeNull()
    expect(box('dest:host:t.px-collect.example')).not.toBeNull()
    await userEvent.click(chip(/^After no/))
    expect(box('dest:tool:meta_pixel')).toBeNull()
    expect(box('dest:host:t.px-collect.example')).toBeNull()
    expect(box('dest:tool:ga4')).not.toBeNull() // still sent after no
    await userEvent.click(chip(/^After yes/))
    expect(box('dest:tool:meta_pixel')).not.toBeNull()
    expect(screen.getByText(/Cookiebot banner: said no, then yes\./)).toBeInTheDocument()
  })

  it('offers only the phases that were measured', () => {
    const consent = {
      banner: 'none',
      how: '',
      tool: '',
      said_no: false,
      said_yes: false,
      pages: [],
      error: '',
    }
    map = { data: { ...SHOP, consent } }
    show()
    expect(screen.queryByRole('group', { name: 'Consent' })).not.toBeInTheDocument()
    expect(screen.getByText(/No consent banner found\./)).toBeInTheDocument()
  })
})

describe('the pop-up', () => {
  it('lists every kind of data through a box, with how we know', async () => {
    show()
    await userEvent.click(chip(/^After yes/))
    await userEvent.click(
      within(box('dest:tool:meta_pixel') as HTMLElement).getAllByRole('button')[0],
    )
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByRole('heading', { name: 'Meta Pixel' })).toBeInTheDocument()
    expect(dialog).toHaveTextContent('Goes to · Advertising · US')
    expect(dialog).toHaveTextContent('3 kinds of data, 1 needs a look')
    const rows = within(within(dialog).getByRole('list', { name: 'Kinds of data' })).getAllByRole(
      'listitem',
    )
    expect(rows).toHaveLength(3)
    expect(rows[0]).toHaveTextContent('Email address, hashed')
    expect(rows[0]).toHaveTextContent('Proven')
    expect(rows[0]).toHaveTextContent('from account details, sent by Meta Pixel · after yes')
    expect(rows[0]).toHaveTextContent(
      "The test account's email address was found as a SHA-256 hash in the request's address.",
    )
    expect(within(rows[0]).getByRole('img', { name: 'Needs a look' })).toBeInTheDocument()
    expect(rows[2]).toHaveTextContent('Seen')
    expect(within(rows[2]).queryByRole('img', { name: 'Needs a look' })).not.toBeInTheDocument()
  })

  it('opens for a sender too, naming where the data goes', async () => {
    show()
    await userEvent.click(within(box('sender:tool:gtm') as HTMLElement).getAllByRole('button')[0])
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByRole('heading', { name: 'Google Tag Manager' })).toBeInTheDocument()
    expect(dialog).toHaveTextContent('from visitor ids to Google Analytics 4')
    expect(dialog).toHaveTextContent(
      "Read from Google Analytics 4's own request format: the cid field.",
    )
  })
})
