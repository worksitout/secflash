// Tests for the Protections page, on the real list (the demo's copy of the catalogue): the
// categories with their counts, the one line of filters, a card with no known state showing none,
// the rolled-up state, the pop-up (steps, sign-up link in a new tab, what SecFlash does, the
// alternative, Check now for admins only), the fine print, and that neither the page nor the list
// ever says SecFlash is unable to do something.
// Uses: vitest, @testing-library/react, user-event, ProtectionsPage, demo/fixtures/protections-page,
// AdminOnly (RoleContext). Used by: `pnpm test`.
import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { RoleContext } from '@/components/AdminOnly'
import { protectionsPage } from '@/demo/fixtures/protections-page'
import { ProtectionsPage } from './ProtectionsPage'

const check = vi.fn()
let data = protectionsPage()

vi.mock('@/api/hooks-protections', () => ({
  useProtectionsPage: () => ({ data, isLoading: false }),
  useCheckProtection: () => ({ mutate: check, isPending: false }),
}))

// Words the page must never use about SecFlash (owner, 2026-11-17).
const FORBIDDEN =
  /can.t check|not checked|cannot|couldn.t check|secflash (can.t|doesn.t|does not|won.t|isn.t able)/i

function show(path = '/protections', admin = true) {
  render(
    <RoleContext.Provider value={admin}>
      <MemoryRouter initialEntries={[path]}>
        <ProtectionsPage />
      </MemoryRouter>
    </RoleContext.Provider>,
  )
  return userEvent.setup()
}

const cards = () => [...document.querySelectorAll<HTMLElement>('[data-card]')]
const card = (id: string) => document.querySelector<HTMLElement>(`[data-card="${id}"]`)!
const names = () => cards().map((c) => c.dataset.card)

async function pick(user: ReturnType<typeof userEvent.setup>, field: string, option: string) {
  await user.click(screen.getByRole('combobox', { name: field }))
  await user.click(screen.getByRole('option', { name: option }))
}

beforeEach(() => {
  data = protectionsPage()
  check.mockReset()
})

describe('Protections page', () => {
  it('lists every tool as a card under its category, with no tabs', () => {
    show()
    expect(screen.getByRole('heading', { level: 1, name: 'Protections' })).toBeInTheDocument()
    expect(cards()).toHaveLength(27)
    expect(screen.getAllByRole('heading', { level: 2 }).map((h) => h.textContent)).toEqual([
      'Your site from outside',
      'Logging in to the server',
      'The server itself',
      'Containers',
      'Your data',
      'Your code and repo',
      'Email and domain',
      'Being told',
    ])
    expect(screen.queryByRole('tab')).toBeNull()
    expect(screen.queryByText(/Back to SecFlash/)).toBeNull()
    expect(screen.queryByText(/Already in SecFlash/)).toBeNull()
    expect(
      screen.getByText(
        'Independent picks. Nobody paid to be listed, and SecFlash earns nothing when you sign up.',
      ),
    ).toBeInTheDocument()
    expect(screen.getByText('27 of 27')).toBeInTheDocument()
  })

  it('has the categories at the side with a count each, and a click keeps one', async () => {
    const user = show()
    const nav = screen.getByRole('navigation', { name: 'Protection categories' })
    const rows = within(nav)
      .getAllByRole('button')
      .map((b) => b.textContent)
    expect(rows).toEqual([
      'Everything27',
      'Your site from outside4',
      'Logging in to the server5',
      'The server itself5',
      'Containers2',
      'Your data3',
      'Your code and repo4',
      'Email and domain2',
      'Being told2',
    ])
    await user.click(within(nav).getByRole('button', { name: /Containers/ }))
    expect(names()).toEqual(['diun', 'dockerbench'])
    expect(within(nav).getByRole('button', { name: /Containers/ })).toHaveAttribute(
      'aria-current',
      'true',
    )
    expect(screen.getByText('2 of 27')).toBeInTheDocument()
  })

  it('filters by search, what it is for, status and cost, and clears', async () => {
    const user = show()
    await user.type(screen.getByRole('searchbox', { name: 'Search protections' }), 'backup')
    expect(names()).toEqual(['restic', 'b2', 'storagebox'])
    await pick(user, 'Cost', 'Paid')
    expect(names()).toEqual(['storagebox'])
    // The side counts follow the filters.
    const nav = screen.getByRole('navigation', { name: 'Protection categories' })
    expect(within(nav).getByRole('button', { name: /Your data/ })).toHaveTextContent('Your data1')
    await user.click(screen.getByRole('button', { name: 'Clear' }))
    expect(cards()).toHaveLength(27)
    expect(screen.queryByRole('button', { name: 'Clear' })).toBeNull()

    await pick(user, 'For', 'Your code repo')
    // Alerts protect everything, so "Being told" stays under every choice.
    expect(names()).toEqual([
      'dependabot',
      'renovate',
      'pushprotect',
      'gitleaks',
      'healthchecks',
      'uptimerobot',
    ])
    await pick(user, 'Status', 'Needs attention')
    expect(names()).toEqual(['pushprotect'])
    await pick(user, 'For', 'For: anything')
    expect(names()).toEqual(['cloudflare', 'pushprotect'])
    await pick(user, 'Status', 'Off')
    expect(names()).toEqual(['wireguard', 'aide', 'diun', 'dnssec'])
    await pick(user, 'Cost', 'Free plan')
    expect(screen.getByText('Nothing matches.')).toBeInTheDocument()
  })

  it('has no status choice for "not known" and no "SecFlash checks it" filter', async () => {
    const user = show()
    expect(screen.getAllByRole('combobox').map((c) => c.getAttribute('aria-label'))).toEqual([
      'For',
      'Status',
      'Cost',
    ])
    await user.click(screen.getByRole('combobox', { name: 'Status' }))
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual([
      'Status: any',
      'On',
      'Off',
      'Needs attention',
    ])
  })

  it('shows a state only where one is known, as plain words', () => {
    show()
    expect(within(card('crowdsec')).getByTestId('tool-state')).toHaveTextContent('On')
    expect(within(card('wireguard')).getByTestId('tool-state')).toHaveTextContent('Off')
    expect(within(card('cloudflare')).getByTestId('tool-state')).toHaveTextContent(
      'On for 2 of 3 apps',
    )
    for (const id of ['arcjet', 'turnstile', 'lynis', 'renovate', 'uptimerobot', 'fail2ban']) {
      expect(within(card(id)).queryByTestId('tool-state'), id).toBeNull()
    }
    // Plain words with a square: no pill, no tinted chip.
    const mark = within(card('crowdsec')).getByTestId('tool-state')
    expect(mark.className).not.toMatch(/rounded-full|bg-ok-surface|border/)
  })

  it('shows the cost, memory only where it is heavy, and one alternative', () => {
    show()
    expect(card('crowdsec')).toHaveTextContent('Fully free')
    expect(card('crowdsec')).toHaveTextContent('needs 150 MB of memory')
    expect(card('crowdsec')).toHaveTextContent('or fail2ban')
    expect(card('fail2ban')).not.toHaveTextContent('memory')
    expect(card('storagebox')).toHaveTextContent('Paid')
    expect(card('storagebox')).toHaveTextContent('or Backblaze B2')
    expect(card('cloudflare')).toHaveTextContent('Free plan')
    expect(card('cloudflare')).toHaveTextContent('Shield in front of the site')
  })

  it('opens a pop-up with the steps, the sign-up page in a new tab and what SecFlash does', async () => {
    const user = show()
    await user.click(card('tailscale'))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByRole('heading', { name: 'Tailscale' })).toBeInTheDocument()
    expect(dialog).toHaveTextContent('curl -fsSL https://tailscale.com/install.sh | sh')
    expect(within(dialog).getAllByRole('button', { name: /Copy/ }).length).toBeGreaterThan(0)
    const account = within(dialog).getByRole('link', { name: /Create account/ })
    expect(account).toHaveAttribute('href', 'https://login.tailscale.com/start')
    expect(account).toHaveAttribute('target', '_blank')
    expect(account).toHaveAttribute('rel', 'noopener noreferrer')
    const site = within(dialog).getByRole('link', { name: 'Tailscale docs' })
    expect(site).toHaveAttribute('target', '_blank')
    expect(site).toHaveAttribute('rel', 'noopener noreferrer')
    expect(dialog).toHaveTextContent('What SecFlash does')
    expect(dialog).toHaveTextContent('SecFlash checks that SSH no longer answers from the internet.')
    // The alternative opens in the same pop-up.
    await user.click(within(dialog).getByRole('button', { name: 'WireGuard' }))
    expect(
      within(screen.getByRole('dialog')).getByRole('heading', { name: 'WireGuard' }),
    ).toBeInTheDocument()
    expect(screen.getByRole('dialog')).toHaveTextContent(
      'SSH still answers from the internet on port 22.',
    )
  })

  it('lists which apps are behind a rolled-up state', async () => {
    show('/protections?tool=cloudflare')
    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent('Where it stands')
    const rows = within(dialog)
      .getAllByRole('listitem')
      .filter((li) => li.textContent?.includes('harborgoods.example'))
    expect(rows.map((r) => r.textContent)).toEqual([
      'shop.harborgoods.exampleOn',
      'docs.harborgoods.exampleOn',
      'api.harborgoods.exampleOff',
    ])
    // Read on each report: nothing to press here.
    expect(within(dialog).queryByRole('button', { name: 'Check now' })).toBeNull()
  })

  it('says nothing about a state it does not know, and offers no account where none is needed', () => {
    show('/protections?tool=lynis')
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).queryByTestId('tool-state')).toBeNull()
    expect(dialog).not.toHaveTextContent('Where it stands')
    expect(within(dialog).queryByRole('link', { name: /account/i })).toBeNull()
    expect(within(dialog).queryByRole('button', { name: 'Check now' })).toBeNull()
    expect(dialog).toHaveTextContent('sudo lynis audit system')
  })

  it('gives Check now to an admin where SecFlash can read the state, never to a member', async () => {
    const user = show('/protections?tool=crowdsec')
    await user.click(screen.getByRole('button', { name: 'Check now' }))
    expect(check).toHaveBeenCalledWith('crowdsec', expect.anything())
    cleanup()
    show('/protections?tool=crowdsec', false)
    expect(screen.getByRole('dialog')).toHaveTextContent('CrowdSec')
    expect(screen.queryByRole('button', { name: 'Check now' })).toBeNull()
  })

  it('never says SecFlash is unable to do something: the list and every pop-up', () => {
    expect(JSON.stringify(data)).not.toMatch(FORBIDDEN)
    show()
    expect(document.body.textContent).not.toMatch(FORBIDDEN)
    for (const tool of data.tools) {
      cleanup()
      show(`/protections?tool=${tool.id}`)
      const text = screen.getByRole('dialog').textContent ?? ''
      expect(text, tool.id).not.toMatch(FORBIDDEN)
      expect(text, tool.id).not.toMatch(/unknown|not verified/i)
    }
  })
})
