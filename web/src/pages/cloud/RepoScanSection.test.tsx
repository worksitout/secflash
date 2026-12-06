// Tests for what the repos use and what we didn't find in them on the Cloud page: the services
// with Connected or a Connect link that only opens the card, the not-found section apart from
// them with one row per gap that opens to its solutions in the API's order and never a severity,
// and the apps with no repo or no scan yet. A connected service whose account is on the page is a
// button that opens that account's check in a pop-up (findings, Load more, Run check, Update the
// token), with the issue panel opening over it; any other row is not a button.
// Uses: vitest, @testing-library/react, RepoScanSection. Used by: `pnpm test`.
import { cleanup, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { CloudProvider } from '@/api/hooks-cloud'
import { RepoScanSection } from './RepoScanSection'
import userEvent from '@testing-library/user-event'

let query: { data?: unknown[]; isLoading: boolean; error?: unknown }

const run = vi.fn()

vi.mock('@/api/hooks-cloud', () => ({
  useRepoScans: () => query,
  useRunCloudCheck: () => ({ mutate: run, isPending: false }),
  useCloudCheckWait: () => ({ waiting: false, wait: vi.fn() }),
}))

const scan = (over: Record<string, unknown>) => ({
  app_id: 1,
  app_name: 'Shop',
  repo: 'me/shop',
  state: 'scanned',
  scanned_at: '2026-11-06T10:00:00Z',
  commit: 'abc',
  uses: [],
  could_add: [],
  ...over,
})

const service = (over: Record<string, unknown>) => ({
  id: 'stripe',
  name: 'Stripe',
  category: 'Payments',
  integration: null,
  connected: false,
  seen_in: ['package.json'],
  ...over,
})

const VERCEL = service({ id: 'vercel', name: 'Vercel', category: 'Hosting', integration: 'vercel', connected: true }) // prettier-ignore
const SUPABASE = service({ id: 'supabase', name: 'Supabase', category: 'Database', integration: 'supabase' }) // prettier-ignore

const SUGGESTION = {
  id: 'error_tracking',
  title: "We didn't find error tracking in this repo.",
  why: 'Without it, you hear about a crash from a user, if at all.',
  options: [
    { name: 'GlitchTip', url: 'https://glitchtip.com/', note: 'Open source', free: true },
    { name: 'Bugsnag', url: 'https://www.bugsnag.com/', note: 'Paid', free: false },
  ],
}

const BACKUPS = {
  id: 'backups',
  title: "We didn't find backups in this repo.",
  why: 'Hosted databases often back up on their own, so check yours is on and try a restore.',
  options: [{ name: 'restic', url: 'https://restic.net/', note: 'Encrypted', free: true }],
}

const finding = (n: number) => ({
  check_id: `cloud.vercel.check.${n}`,
  code: 'SF-CLD-404',
  severity: 'medium' as const,
  title: `Vercel finding ${n}`,
  location: `vercel:project-${n}`,
  summary: 'What it means.',
  fix: `Fix number ${n}.`,
})

const account = (over: Partial<CloudProvider> = {}): CloudProvider => ({
  provider: 'vercel',
  name: 'Vercel',
  connected: true,
  status: 'done',
  error: '',
  checked_at: '2026-11-06T10:00:00Z',
  findings: [],
  ...over,
})

const show = (rows: unknown[], providers: CloudProvider[] = []) => {
  query = { data: rows, isLoading: false }
  return render(
    <MemoryRouter initialEntries={['/cloud']}>
      <div role="group" aria-label="What your repos use">
        <RepoScanSection providers={providers} only="uses" />
      </div>
      <div role="group" aria-label="Not found in your repos">
        <RepoScanSection providers={providers} only="gaps" />
      </div>
    </MemoryRouter>,
  )
}

const group = (name: string) => screen.getByRole('group', { name })
const uses = () => screen.getByRole('list', { name: 'Shop uses' })

describe('What the repos use, and what we didn’t find', () => {
  it('shows what the repo uses, with where it was seen', () => {
    show([scan({ uses: [service({})] })])
    const card = screen.getByRole('region', { name: 'Shop' })
    expect(card).toHaveTextContent('me/shop')
    expect(within(uses()).getByText('Stripe')).toBeInTheDocument()
    expect(uses()).toHaveTextContent('Payments')
    expect(uses()).toHaveTextContent('package.json')
  })

  it('says Connected, or links to the card, and neither without an integration', () => {
    show([scan({ uses: [VERCEL, SUPABASE, service({})] })])
    const list = within(uses())
    expect(list.getByText('Connected')).toBeInTheDocument()
    const connect = list.getByRole('link', { name: 'Connect Supabase' })
    expect(connect.getAttribute('href')).toContain('integrations=supabase')
    expect(list.getAllByRole('link')).toHaveLength(1)
  })

  it('takes no token: Connect is a link, nothing here is a form or a button', () => {
    show([scan({ uses: [SUPABASE] })])
    expect(screen.queryByRole('button')).not.toBeInTheDocument()
    expect(screen.queryByRole('textbox')).not.toBeInTheDocument()
  })

  it('never nags about what is not connected', () => {
    const { container } = show([scan({ uses: [VERCEL, SUPABASE, service({})] })])
    expect(screen.queryByRole('group', { name: 'Not connected' })).not.toBeInTheDocument()
    expect(container.textContent).not.toMatch(/isn’t connected|Could add is a suggestion/)
  })

  it('keeps what was found and what was not in two separate sections', () => {
    show([scan({ uses: [service({})], could_add: [SUGGESTION] })])
    const found = group('What your repos use')
    const missing = group('Not found in your repos')
    expect(found).not.toContainElement(missing)
    expect(missing).not.toContainElement(found)
    expect(found.compareDocumentPosition(missing) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(within(found).getByText('Stripe')).toBeInTheDocument()
    expect(found).not.toHaveTextContent(/error tracking/i)
    expect(within(missing).queryByText('Stripe')).not.toBeInTheDocument()
    expect(within(missing).getByRole('heading', { name: /Error tracking/ })).toBeInTheDocument()
  })

  it('says "didn’t find" and "Potential solutions" once, not on every row', () => {
    show([scan({ could_add: [SUGGESTION, BACKUPS] })])
    const missing = group('Not found in your repos')
    expect(within(missing).getAllByText(/didn.t find/)).toHaveLength(1)
    expect(within(missing).getAllByText('Potential solutions')).toHaveLength(1)
    expect(missing).not.toHaveTextContent('in this repo')
  })

  it('opens a gap in place to its solutions, in the API’s order', async () => {
    show([scan({ could_add: [SUGGESTION, BACKUPS] })])
    const missing = within(group('Not found in your repos'))
    expect(missing.queryAllByRole('link')).toHaveLength(0)
    const row = missing.getByRole('button', { name: /Error tracking/ })
    expect(row).toHaveAttribute('aria-expanded', 'false')
    expect(row).toHaveTextContent('Without it, you hear about a crash from a user, if at all.')
    await userEvent.click(row)
    expect(row).toHaveAttribute('aria-expanded', 'true')
    const links = missing.getAllByRole('link')
    expect(links.map((a) => a.textContent)).toEqual(['GlitchTip', 'Bugsnag'])
    expect(links[0]).toHaveAttribute('href', 'https://glitchtip.com/')
    expect(links[0]).toHaveAttribute('rel', 'noopener noreferrer')
    expect(missing.getByText('Open source')).toBeInTheDocument()
    await userEvent.click(missing.getByRole('button', { name: /Backups/ }))
    expect(missing.getAllByRole('link').map((a) => a.textContent)).toEqual([
      'GlitchTip',
      'Bugsnag',
      'restic',
    ])
  })

  it('lists a gap once across repos, naming each repo that lacks it', () => {
    show([
      scan({ could_add: [SUGGESTION, BACKUPS] }),
      scan({ app_id: 2, app_name: 'API', repo: 'me/api', could_add: [BACKUPS] }),
    ])
    const missing = within(group('Not found in your repos'))
    expect(missing.getAllByRole('button')).toHaveLength(2)
    expect(missing.getByRole('button', { name: /Backups/ })).toHaveTextContent('Shop, API')
    expect(missing.getByRole('button', { name: /Error tracking/ })).not.toHaveTextContent('API')
  })

  it('says so in one line when nothing is missing, or no repo was read yet', () => {
    show([scan({ uses: [service({})] })])
    expect(group('Not found in your repos')).toHaveTextContent(/^Nothing we look for is missing\.$/)
    cleanup()
    show([scan({ state: 'not_scanned', scanned_at: null })])
    expect(group('Not found in your repos')).toHaveTextContent(
      /^No code scan has read a repo yet\.$/,
    )
  })

  it('gives a suggestion no severity word', () => {
    const { container } = show([scan({ could_add: [SUGGESTION] })])
    expect(container.textContent).not.toMatch(/critical|medium|high|severity/i)
  })

  it('says so when it recognises nothing', () => {
    show([scan({})])
    expect(screen.getByRole('region', { name: 'Shop' })).toHaveTextContent(
      'We didn’t recognise a service in this repo.',
    )
  })

  it('gives an app with no repo the link to connect one', () => {
    show([scan({ app_id: 7, app_name: 'Docs', repo: null, state: 'no_repo' })])
    expect(screen.getByText('Docs')).toBeInTheDocument()
    const link = screen.getByRole('link', { name: 'Link a GitHub repo in App settings' })
    expect(link).toHaveAttribute('href', '/apps/7/settings#github-repo')
  })

  it('says when no code scan has read the repo yet', () => {
    show([scan({ state: 'not_scanned', scanned_at: null })])
    expect(screen.getByRole('region', { name: 'Shop' })).toHaveTextContent(
      'The next code scan fills this in.',
    )
  })

  it('makes a connected service a button that opens its account in a pop-up', async () => {
    const findings = Array.from({ length: 30 }, (_, n) => finding(n + 1))
    show([scan({ uses: [VERCEL, SUPABASE, service({})] })], [account({ findings })])
    const row = within(uses()).getByRole('button', { name: /Vercel/ })
    expect(row).toHaveTextContent('Connected')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    await userEvent.click(row)
    const popup = within(screen.getByRole('dialog', { name: 'Vercel' }))
    expect(popup.getByText('Vercel finding 1')).toBeInTheDocument()
    expect(popup.getByText(/^Checked /)).toBeInTheDocument()
    expect(popup.getByText('Showing 25 of 30')).toBeInTheDocument()
    expect(popup.queryByText('Vercel finding 26')).not.toBeInTheDocument()
    await userEvent.click(popup.getByRole('button', { name: 'Load more' }))
    expect(popup.getByText('Vercel finding 30')).toBeInTheDocument()
    expect(popup.getByText('Showing 30 of 30')).toBeInTheDocument()
    await userEvent.click(popup.getByRole('button', { name: 'Run check' }))
    expect(run).toHaveBeenCalledWith('vercel', expect.anything())
  })

  it('always offers Update the token in the pop-up, once, and closes on the way', async () => {
    const skipped = [{ check: 'Firewall', needs: 'Project: Read' }]
    show([scan({ uses: [VERCEL] })], [account({ findings: [finding(1)], skipped })])
    await userEvent.click(within(uses()).getByRole('button', { name: /Vercel/ }))
    const popup = within(screen.getByRole('dialog', { name: 'Vercel' }))
    expect(
      popup.getByText(/Needs more permission: Firewall \(Project: Read\)\./),
    ).toBeInTheDocument()
    const link = popup.getByRole('link', { name: 'Update the token' })
    expect(link.getAttribute('href')).toContain('integrations=vercel')
    await userEvent.click(link)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('opens a finding’s panel over the pop-up, and Esc closes only the panel', async () => {
    show([scan({ uses: [VERCEL] })], [account({ findings: [finding(1)] })])
    await userEvent.click(within(uses()).getByRole('button', { name: /Vercel/ }))
    const popup = screen.getByRole('dialog', { name: 'Vercel' })
    const line = within(popup).getByRole('button', { name: /Vercel finding 1/ })
    await userEvent.click(line)
    const panel = screen.getByRole('dialog', { name: 'Vercel finding 1' })
    expect(within(panel).getByText('Fix number 1.')).toBeInTheDocument()
    // The panel is later in the page than the pop-up, so it is drawn over it.
    expect(popup.compareDocumentPosition(panel) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    await userEvent.keyboard('{Escape}')
    expect(screen.queryByRole('dialog', { name: 'Vercel finding 1' })).not.toBeInTheDocument()
    expect(popup).toBeInTheDocument()
    expect(line).toHaveFocus()
    await userEvent.keyboard('{Escape}')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('leaves a row that is not connected, or has no account here, as plain text', () => {
    // Supabase isn't connected; Vercel is, but the page has no Vercel account row.
    show([scan({ uses: [VERCEL, SUPABASE, service({})] })], [account({ provider: 'hetzner' })])
    expect(within(uses()).queryByRole('button')).not.toBeInTheDocument()
    expect(within(uses()).getByText('Connected')).toBeInTheDocument()
    cleanup()
    const off = account({ provider: 'supabase', name: 'Supabase', connected: false })
    show([scan({ uses: [SUPABASE] })], [off])
    expect(within(uses()).queryByRole('button')).not.toBeInTheDocument()
  })

  it('shows nothing with no apps', () => {
    const { container } = show([])
    expect(container).toHaveTextContent(/^$/)
  })
})
