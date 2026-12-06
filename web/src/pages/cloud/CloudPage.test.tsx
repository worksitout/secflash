// Tests for the Cloud page's second sidebar and its Hosting accounts part: the entries in their
// groups and order, What the repos use only once a repo is in view, Hosting accounts as one entry
// with a total however many accounts there are, the compact list (problems first, when each was
// checked or that its check failed, one quiet Connect link, nothing for an account that isn't
// connected), a row opening that account's full card at a linkable address with a back arrow to
// the list, and the card itself: findings and the fix in the panel, Run check, a failed check
// keeping its old findings with the reason, a clean result, what's marked as expected kept apart,
// the parts that need more permission, the GitHub card's repo list, and a long list of findings a
// page at a time with the Load more strip as the card's last row. The other parts have their own
// tests (CloudParts.test.tsx).
// Uses: vitest, @testing-library/react, CloudPage, overviewFixture. Used by: `pnpm test`.
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter, useLocation } from 'react-router'
import type { CloudOverview, CloudProvider } from '@/api/hooks-cloud'
import { CloudPage } from './CloudPage'
import { overviewOf } from './overviewFixture'

const run = vi.fn()
let rows: unknown[] = []
let repoRows: unknown[] = []
let groups: Partial<CloudOverview> = {}

vi.mock('@/api/hooks-cloud', () => ({
  useCloud: () => ({ data: rows, isLoading: false }),
  useRunCloudCheck: () => ({ mutate: run, isPending: false }),
  useCloudCheckWait: () => ({ waiting: false, wait: vi.fn() }),
  useRepoScans: () => ({ isLoading: false, data: repoRows }),
  cloudStamp: () => '',
  useCloudOverview: () => ({
    isLoading: false,
    data: overviewOf(rows as CloudProvider[], groups),
  }),
}))

const provider = (over: Record<string, unknown>) => ({
  provider: 'hetzner',
  name: 'Hetzner Cloud',
  connected: true,
  status: 'done',
  error: '',
  checked_at: '2026-11-06T10:00:00Z',
  findings: [],
  ...over,
})

const finding = {
  check_id: 'cloud.hetzner.no_firewall.box',
  severity: 'medium',
  title: 'Server box has no Hetzner firewall',
  location: 'hetzner:box',
  summary: 'Every port can be reached.',
  fix: 'Create a firewall.',
}

function Where() {
  const { search } = useLocation()
  return <output data-testid="where">{search}</output>
}

/** The page at an address; by default with the Hetzner account open. */
const show = (at = '/cloud?part=accounts&account=hetzner') =>
  render(
    <MemoryRouter initialEntries={[at]}>
      <CloudPage />
      <Where />
    </MemoryRouter>,
  )

const LIST = '/cloud?part=accounts'
const nav = () => within(screen.getByRole('navigation', { name: 'Cloud' }))
const where = () => screen.getByTestId('where').textContent

describe('Cloud page', () => {
  beforeEach(() => {
    repoRows = []
    groups = {}
  })

  it('lists its parts in a second sidebar, in the plan’s order', () => {
    rows = [provider({})]
    show('/cloud')
    const names = nav()
      .getAllByRole('button')
      .map((b) => b.textContent?.trim())
    expect(names).toEqual(['Setup files', 'Containers', 'Hosting accounts', 'Servers'])
    expect(nav().getByText('Repo setup')).toBeInTheDocument()
    expect(nav().getByText('Hosting')).toBeInTheDocument()
    // Nothing to fix anywhere: it opens on the first part.
    expect(nav().getByRole('button', { name: /^Setup files/ })).toHaveAttribute(
      'aria-current',
      'page',
    )
  })

  it('has What the repos use once a repo is in view', () => {
    rows = [provider({})]
    show('/cloud?part=uses')
    expect(nav().queryByRole('button', { name: /What the repos use/ })).toBeNull()
    cleanup()
    repoRows = [
      { app_id: 1, app_name: 'Shop', repo: null, state: 'no_repo', uses: [], could_add: [] },
    ]
    groups = {
      setup_files: { state: 'not_checked', to_fix: 0, note: '', unchecked: [], parts: [] },
    }
    show('/cloud?part=uses')
    const part = screen.getByRole('region', { name: 'What your repos use' })
    expect(
      within(part).getByRole('link', { name: 'Link a GitHub repo in App settings' }),
    ).toBeInTheDocument()
  })

  it('makes Hosting accounts one entry with the total, however many accounts', () => {
    rows = [
      provider({ findings: [finding] }),
      provider({ provider: 'vercel', name: 'Vercel', findings: [{ ...finding, check_id: 'v' }] }),
      provider({ provider: 'github', name: 'GitHub' }),
    ]
    show('/cloud')
    const entry = nav().getByRole('button', { name: /^Hosting accounts/ })
    expect(entry).toHaveAccessibleName('Hosting accounts 2 to fix')
    expect(within(entry).getByTestId('severity-dot')).toBeInTheDocument()
    expect(nav().queryByRole('button', { name: /Vercel|GitHub|Hetzner/ })).toBeNull()
    // The only thing to fix is there, so the page opens on it.
    expect(entry).toHaveAttribute('aria-current', 'page')
    expect(screen.getByRole('region', { name: 'Hosting accounts' })).toBeInTheDocument()
  })

  it('lists the accounts compactly, problems first, with when each was checked', () => {
    rows = [
      provider({ provider: 'aaa', name: 'Clean host' }),
      provider({ provider: 'bbb', name: 'Broken host', status: 'failed', error: 'nope' }),
      provider({ findings: [finding, { ...finding, check_id: 'x', severity: 'info' }] }),
      provider({ provider: 'off', name: 'Not connected', connected: false }),
    ]
    show(LIST)
    const part = within(screen.getByRole('region', { name: 'Hosting accounts' }))
    // The heading line: when last checked and the total.
    expect(part.getAllByText('1 to fix')).toHaveLength(2) // the heading and Hetzner's row
    const list = within(part.getByRole('list', { name: 'Connected accounts' }))
    const links = list.getAllByRole('link')
    expect(links.map((l) => l.textContent?.split(/\d| to fix|Nothing|Couldn/)[0])).toEqual([
      'Hetzner Cloud',
      'Broken host',
      'Clean host',
    ])
    expect(links[0]).toHaveTextContent('Hetzner Cloud1 to fixChecked')
    expect(links[1]).toHaveTextContent('Last check failed')
    expect(links[2]).toHaveTextContent('Nothing to fix')
    expect(links[0]).toHaveAttribute('href', `${LIST}&account=hetzner`)
    // Not connected: not listed. One quiet link to connect one.
    expect(part.queryByText('Not connected')).toBeNull()
    expect(part.getByRole('link', { name: 'Connect an account' })).toHaveAttribute(
      'href',
      expect.stringContaining('integrations=cloud'),
    )
    // The list holds no findings: they are on the account's own card.
    expect(part.queryByText('Server box has no Hetzner firewall')).toBeNull()
  })

  it('opens an account from its row, with a back arrow to the list, at an address of its own', () => {
    rows = [provider({ findings: [finding] }), provider({ provider: 'vercel', name: 'Vercel' })]
    show(LIST)
    fireEvent.click(screen.getByRole('link', { name: /^Hetzner Cloud/ }))
    expect(where()).toBe('?part=accounts&account=hetzner')
    const card = screen.getByRole('region', { name: 'Hetzner Cloud' })
    expect(card).toHaveTextContent('Server box has no Hetzner firewall')
    expect(screen.queryByRole('region', { name: 'Vercel' })).toBeNull()
    expect(screen.queryByRole('list', { name: 'Connected accounts' })).toBeNull()
    // The sidebar keeps Hosting accounts open.
    expect(nav().getByRole('button', { name: /^Hosting accounts/ })).toHaveAttribute(
      'aria-current',
      'page',
    )
    fireEvent.click(screen.getByRole('link', { name: 'Hosting accounts' }))
    expect(where()).toBe('?part=accounts')
    expect(screen.getByRole('list', { name: 'Connected accounts' })).toBeInTheDocument()
    // The sidebar entry also goes back to the list.
    fireEvent.click(screen.getByRole('link', { name: /^Vercel/ }))
    fireEvent.click(nav().getByRole('button', { name: /^Hosting accounts/ }))
    expect(where()).toBe('?part=accounts')
  })

  it('opens the list for an account that isn’t connected, and an account without ?part=', () => {
    rows = [provider({}), provider({ provider: 'off', name: 'Off', connected: false })]
    show('/cloud?part=accounts&account=off')
    expect(screen.getByRole('list', { name: 'Connected accounts' })).toBeInTheDocument()
    cleanup()
    show('/cloud?account=hetzner')
    expect(screen.getByRole('region', { name: 'Hetzner Cloud' })).toBeInTheDocument()
  })

  it('shows a connected provider with its findings, and the fix in the panel', () => {
    rows = [provider({ findings: [finding] })]
    show()
    const card = screen.getByRole('region', { name: 'Hetzner Cloud' })
    expect(card).toHaveTextContent('Server box has no Hetzner firewall')
    expect(card).not.toHaveTextContent('Create a firewall.')
    fireEvent.click(within(card).getByRole('button', { name: /Server box has no/ }))
    expect(within(screen.getByRole('dialog')).getByText('Create a firewall.')).toBeInTheDocument()
  })

  it('shows 25 findings, then more, with the footer as the card’s last strip', () => {
    const many = Array.from({ length: 30 }, (_, n) => ({
      ...finding,
      check_id: `cloud.hetzner.check.${n}`,
      title: `Finding number ${n + 1}`,
    }))
    const repo = { repo: 'me/shop', private: true, branch: 'main', parts: {} }
    rows = [
      provider({
        findings: many,
        expected: [{ ...finding, check_id: 'cloud.other', title: 'A marked one' }],
        skipped: [{ check: 'Firewalls', needs: '' }],
        data: { repos: [repo] },
      }),
    ]
    show()
    const region = screen.getByRole('region', { name: 'Hetzner Cloud' })
    const card = within(region)
    expect(card.getByText('Showing 25 of 30')).toBeInTheDocument()
    expect(card.getByLabelText('Rows')).toBeInTheDocument()
    expect(card.getByText('Finding number 25')).toBeInTheDocument()
    expect(card.queryByText('Finding number 26')).toBeNull()
    // Nothing follows the footer: what was marked, the repos and what wasn't read sit above.
    const footer = region.querySelector('[data-list-footer]')
    expect(footer?.parentElement?.lastElementChild).toBe(footer)
    expect(region.lastElementChild?.lastElementChild).toBe(footer?.parentElement)
    for (const above of [
      card.getByText('Marked as expected (1)'),
      card.getByText('me/shop'),
      card.getByText(/Couldn’t read this time: Firewalls\./),
    ])
      expect(above.compareDocumentPosition(footer!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    fireEvent.click(card.getByRole('button', { name: 'Load more' }))
    expect(card.getByText('Finding number 30')).toBeInTheDocument()
    expect(card.getByText('Showing 30 of 30')).toBeInTheDocument()
    expect(card.queryByRole('button', { name: 'Load more' })).toBeNull()
  })

  it('gives a short list of findings no footer', () => {
    rows = [provider({ findings: [finding] })]
    show()
    const region = screen.getByRole('region', { name: 'Hetzner Cloud' })
    expect(region.querySelector('[data-list-footer]')).toBeNull()
  })

  it('runs a check', () => {
    rows = [provider({})]
    show()
    fireEvent.click(screen.getByRole('button', { name: 'Run check' }))
    expect(run).toHaveBeenCalledWith('hetzner', expect.anything())
  })

  it('keeps old findings and says why when a check fails', () => {
    rows = [
      provider({ status: 'failed', error: 'The service refused the token', findings: [finding] }),
    ]
    show()
    const card = within(screen.getByRole('region', { name: 'Hetzner Cloud' }))
    expect(card.getByText(/The service refused the token/)).toBeInTheDocument()
    expect(card.getByText('Server box has no Hetzner firewall')).toBeInTheDocument()
  })

  it('says a clean check is clean', () => {
    rows = [provider({})]
    show()
    expect(screen.getByText('Nothing found.')).toBeInTheDocument()
  })

  it('offers Mark as expected and keeps what is marked apart', () => {
    const marked = { ...finding, check_id: 'cloud.other', title: 'A marked one' }
    rows = [provider({ findings: [finding], expected: [marked] })]
    show()
    const card = within(screen.getByRole('region', { name: 'Hetzner Cloud' }))
    expect(card.getByRole('button', { name: 'Mark as expected' })).toBeInTheDocument()
    expect(card.getByText('Marked as expected (1)')).toBeInTheDocument()
    expect(card.getByRole('button', { name: 'Bring back', hidden: true })).toBeInTheDocument()
  })

  it('does not call a check clean when everything was marked', () => {
    rows = [provider({ expected: [finding] })]
    show()
    expect(screen.getByText('Nothing else found.')).toBeInTheDocument()
    expect(screen.queryByText('Nothing found.')).toBeNull()
  })

  it('never calls a failed check clean', () => {
    rows = [provider({ status: 'failed', error: 'nope' })]
    show()
    expect(screen.queryByText('Nothing found.')).toBeNull()
  })

  it('names the parts that need more permission, with a link to the card', () => {
    rows = [
      provider({
        provider: 'cloudflare',
        name: 'Cloudflare',
        findings: [finding],
        skipped: [
          { check: 'WAF managed rules', needs: 'Zone WAF: Read' },
          { check: 'Bot Fight Mode', needs: 'Bot Management: Read' },
        ],
      }),
    ]
    show('/cloud?part=accounts&account=cloudflare')
    const card = within(screen.getByRole('region', { name: 'Cloudflare' }))
    expect(
      card.getByText(
        /Needs more permission: WAF managed rules \(Zone WAF: Read\), Bot Fight Mode \(Bot Management: Read\)\./,
      ),
    ).toBeInTheDocument()
    expect(card.getByRole('link', { name: 'Update the token' })).toHaveAttribute(
      'href',
      expect.stringContaining('integrations=cloudflare'),
    )
    expect(card.getByText('Server box has no Hetzner firewall')).toBeInTheDocument()
  })

  it('says nothing about permissions when every part was read', () => {
    rows = [provider({ skipped: [] })]
    show()
    expect(screen.queryByText(/Needs more permission/)).toBeNull()
  })

  it('lists the linked repos in the GitHub card, and in no other', () => {
    const repo = {
      repo: 'me/shop',
      private: true,
      branch: 'main',
      parts: {
        branch_protection: 'on',
        dependabot_alerts: 'on',
        dependabot_updates: 'on',
        secret_scanning: 'unavailable',
        push_protection: 'unavailable',
        code_scanning: 'unavailable',
      },
    }
    rows = [
      provider({ data: { servers: [] } }),
      provider({ provider: 'github', name: 'GitHub', data: { repos: [repo] } }),
    ]
    show('/cloud?part=accounts&account=github')
    const card = within(screen.getByRole('region', { name: 'GitHub' }))
    expect(card.getByRole('group', { name: 'me/shop' })).toBeInTheDocument()
    expect(card.getAllByText('Not available on this repo')).toHaveLength(3)
    cleanup()
    show()
    const hetzner = within(screen.getByRole('region', { name: 'Hetzner Cloud' }))
    expect(hetzner.queryByRole('group')).toBeNull()
  })

  it('is one line with one quiet link when no account is connected', () => {
    rows = [provider({ provider: 'cloudflare', name: 'Cloudflare', connected: false })]
    show(LIST)
    expect(screen.queryByRole('link', { name: 'Cloudflare' })).toBeNull()
    expect(screen.queryByRole('region', { name: 'Cloudflare' })).toBeNull()
    // One line, with one quiet link: no sentence about what connecting would give.
    const part = screen.getByRole('region', { name: 'Hosting accounts' })
    expect(part).toHaveTextContent(
      /^Hosting accountsNo hosting account connected\.Connect an account$/,
    )
    // The Integrations pop-up on its Hosting and cloud category.
    expect(within(part).getByRole('link', { name: 'Connect an account' })).toHaveAttribute(
      'href',
      expect.stringContaining('integrations=cloud'),
    )
    // The entry carries no mark when there is nothing to check.
    expect(nav().getByRole('button', { name: /^Hosting accounts/ })).toHaveAccessibleName(
      'Hosting accounts',
    )
  })
})
