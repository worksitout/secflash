// Tests for the Integrations pop-up: it opens from the user menu and from ?integrations links (a
// card with ?integrations=<id>, also from the old Settings → Integrations address, which is gone
// from Settings), a card per service with its logo or an empty logo space and Connected / Not
// connected, the category list, search and the All / Connected / Not connected filter (admins
// only), opening on a category from the address (?integrations=channels: every alert channel), a
// card's detail (steps left, key link and field right, Test once saved, Google's two services)
// and the arrow back to the grid, the GitHub detail's apps list, a member's read-only view, and
// showing a saved key with a fresh 2FA code (hidden again after 30 seconds).
// Uses: vitest, @testing-library/react, react-router, react-query, IntegrationsModal, UserMenu,
// SettingsPage, AdminOnly (RoleContext), lib/integrations, lib/integrationTypes. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router'
import { ApiError } from '@/api/client'
import { RoleContext } from '@/components/AdminOnly'
import { UserMenu } from '@/components/UserMenu'
import { deliveryText } from '@/lib/alertDelivery'
import { isConnected, telegramUrl } from '@/lib/integrationTypes'
import { INTEGRATIONS } from '@/lib/integrations'
import SettingsPage, { SETTINGS_SECTIONS } from '@/pages/settings/SettingsPage'
import { IntegrationsModal } from './IntegrationsModal'

const mutation = { mutate: vi.fn(), mutateAsync: vi.fn(), isPending: false }
const linkRepo = vi.fn()
const reveal = { mutateAsync: vi.fn(), reset: vi.fn(), isPending: false }

const APPS = [
  { id: 1, name: 'Shop', url: 'https://shop.example', repo: 'me/shop' },
  { id: 2, name: 'Blog', url: 'https://blog.example', repo: null },
  { id: 3, name: 'Notes', url: 'https://notes.example', repo: null },
]
vi.mock('@/api/hooks', () => ({
  useMe: () => ({ data: { email: 'admin@example.com', is_admin: true } }),
  useApps: () => ({ isLoading: false, data: APPS }),
  useUpdateApp: () => ({ mutate: linkRepo, isPending: false }),
}))
// Whether a GitHub token is saved, per test.
const GITHUB = { connected: true }
vi.mock('@/api/hooks-install', () => ({ useHosted: () => false }))
vi.mock('@/api/hooks-cloud', () => ({
  useRunCloudCheck: () => ({ mutateAsync: vi.fn() }),
  waitForCloudCheck: vi.fn(),
}))

vi.mock('@/api/hooks-alerts', () => ({
  useSettings: () => ({
    isLoading: false,
    data: {
      values: { smtp_host: '', alert_email_to: '' },
      secrets_set: { google_api_key: true, ntfy_url: false, github_token: GITHUB.connected },
    },
  }),
  useSaveSettings: () => mutation,
  useSendTestAlert: () => mutation,
  useIntegrationTest: () => mutation,
  useRevealSecret: () => reveal,
}))
vi.mock('@/api/hooks-projects', () => ({
  useGithubRepos: () => ({
    isLoading: false,
    isError: false,
    data: [
      { full_name: 'me/shop', default_branch: 'main', private: true, homepage: '' },
      { full_name: 'me/blog-site', default_branch: 'main', private: false, homepage: '' },
    ],
  }),
}))
afterEach(() => {
  GITHUB.connected = true
  reveal.mutateAsync.mockReset()
  vi.useRealTimers()
})

function Where() {
  const { pathname, search } = useLocation()
  return <output data-testid="where">{pathname + search}</output>
}

function show(path = '/?integrations', extra?: ReactNode, admin = true) {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <RoleContext.Provider value={admin}>
        <MemoryRouter initialEntries={[path]}>
          {extra}
          <IntegrationsModal />
          <Where />
        </MemoryRouter>
      </RoleContext.Provider>
    </QueryClientProvider>,
  )
}

function card(name: string) {
  // The name starts with the logo's label ("<Company> logo") when it differs from the card's.
  const n = name.replace(/[()]/g, '\\$&')
  // The tagline follows the name with no space, so "GitHub" isn't also "GitHub Issues".
  return screen.getByRole('button', { name: new RegExp(`^(.+? logo)?${n}(?! )`) })
}

const where = () => screen.getByTestId('where').textContent

describe('Integrations pop-up', () => {
  it('opens from the user menu', async () => {
    const user = userEvent.setup()
    show('/apps', <UserMenu />)
    expect(screen.queryByRole('dialog')).toBeNull()
    await user.click(screen.getByRole('button', { name: /admin@example.com/ }))
    await user.click(await screen.findByRole('menuitem', { name: 'Integrations' }))
    expect(await screen.findByRole('dialog', { name: 'Integrations' })).toBeInTheDocument()
    // It opens on top of the page you were on.
    expect(where()).toBe('/apps?integrations=')
  })

  it('shows a card per service with its status and logo or an empty logo space', () => {
    show()
    for (const it of INTEGRATIONS) expect(card(it.name)).toBeInTheDocument()
    expect(within(card('Google')).getByText('Connected')).toBeInTheDocument()
    expect(within(card('ntfy')).getByText('Not connected')).toBeInTheDocument()
    expect(within(card('Google')).getByRole('img', { name: 'Google logo' })).toBeInTheDocument()
    expect(within(card('Email')).getByTestId('logo')).toBeEmptyDOMElement()
    // Google, GitHub, and GitHub Issues, which uses GitHub's token.
    expect(screen.getByText(`3 of ${INTEGRATIONS.length} connected`)).toBeInTheDocument()
  })

  it('filters by category and by search', async () => {
    const user = userEvent.setup()
    show()
    const nav = screen.getByRole('navigation', { name: 'Integration categories' })
    await user.click(within(nav).getByRole('button', { name: /^Code/ }))
    expect(within(nav).getByRole('button', { name: /^Code/ })).toHaveAttribute(
      'aria-current',
      'true',
    )
    expect(card('GitHub')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Google logoGoogle/ })).toBeNull()
    await user.click(within(nav).getByRole('button', { name: /^All/ }))
    await user.type(screen.getByRole('searchbox', { name: 'Search integrations' }), 'telegram')
    expect(
      await screen.findByRole('list', { name: 'Alerts by email, push and webhook' }),
    ).toBeInTheDocument()
    expect(card('Telegram')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^ntfy logontfy/ })).toBeNull()
    await user.type(screen.getByRole('searchbox', { name: 'Search integrations' }), 'zzz')
    expect(await screen.findByText(/No integration matches/)).toBeInTheDocument()
  })

  it('shows only the connected ones, or only the ones not connected, and the counts follow', async () => {
    const user = userEvent.setup()
    show()
    const nav = screen.getByRole('navigation', { name: 'Integration categories' })
    await user.click(screen.getByRole('combobox', { name: 'Show' }))
    await user.click(screen.getByRole('option', { name: 'Connected' }))
    expect(card('Google')).toBeInTheDocument()
    expect(card('GitHub Issues')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^ntfy logontfy/ })).toBeNull()
    expect(within(nav).getByRole('button', { name: /^All/ })).toHaveTextContent('3')
    await user.click(screen.getByRole('combobox', { name: 'Show' }))
    await user.click(screen.getByRole('option', { name: 'Not connected' }))
    expect(card('ntfy')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Google logoGoogle/ })).toBeNull()
    expect(within(nav).getByRole('button', { name: /^All/ })).toHaveTextContent(
      String(INTEGRATIONS.length - 3),
    )
  })

  it('a member has no connected filter', () => {
    show('/?integrations', undefined, false)
    expect(screen.queryByRole('combobox', { name: 'Show' })).toBeNull()
  })

  it('opens on a category from the address: ?integrations=channels is every alert channel', async () => {
    const user = userEvent.setup()
    show('/alerts?integrations=channels')
    const nav = screen.getByRole('navigation', { name: 'Integration categories' })
    const entry = within(nav).getByRole('button', { name: /^Alert channels/ })
    expect(entry).toHaveAttribute('aria-current', 'true')
    expect(entry).toHaveTextContent('10')
    for (const title of [
      'Alerts to team chat',
      'On-call paging',
      'Alerts by email, push and webhook',
    ])
      expect(screen.getByRole('list', { name: title })).toBeInTheDocument()
    for (const name of [
      'Slack',
      'Discord',
      'Microsoft Teams',
      'Matrix',
      'Google Chat',
      'PagerDuty',
      'Email',
      'ntfy',
      'Telegram',
      'Webhook',
    ])
      expect(card(name)).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Speed tests' })).toBeNull()
    // A card and back: still on the alert channels.
    await user.click(card('Telegram'))
    expect(where()).toBe('/alerts?integrations=telegram')
    await user.click(screen.getByRole('button', { name: 'All integrations' }))
    const again = screen.getByRole('navigation', { name: 'Integration categories' })
    expect(within(again).getByRole('button', { name: /^Alert channels/ })).toHaveAttribute(
      'aria-current',
      'true',
    )
  })

  it('opens a card’s detail in the same pop-up, and the arrow goes back to the grid', async () => {
    const user = userEvent.setup()
    show()
    await user.click(card('Google'))
    const dialog = screen.getByRole('dialog', { name: 'Google' })
    expect(where()).toBe('/?integrations=google')
    expect(within(dialog).getByText('Where to get it')).toBeInTheDocument()
    // One key, both services named.
    expect(within(dialog).getByText('PageSpeed Insights')).toBeInTheDocument()
    expect(within(dialog).getByText('Chrome UX Report')).toBeInTheDocument()
    const links = within(dialog).getAllByRole('link')
    expect(links[0]).toHaveAttribute('href', 'https://console.cloud.google.com')
    expect(links[0]).toHaveAttribute('target', '_blank')
    expect(within(dialog).getByRole('button', { name: /Test/ })).toBeEnabled()
    await user.click(within(dialog).getByRole('button', { name: 'All integrations' }))
    expect(screen.getByRole('dialog', { name: 'Integrations' })).toBeInTheDocument()
    expect(card('Google')).toHaveFocus()
    await user.click(card('ntfy'))
    expect(within(screen.getByRole('dialog')).getByRole('button', { name: /Test/ })).toBeDisabled()
  })

  it('puts the link to make the key next to the field, in the Connect column', async () => {
    GITHUB.connected = false // no token yet: the empty Token field shows
    show('/?integrations=github')
    const connect = screen.getByRole('region', { name: 'Connect' })
    const link = within(connect).getByRole('link', { name: /Create a token/ })
    expect(link).toHaveAttribute('href', 'https://github.com/settings/personal-access-tokens/new')
    expect(link).toHaveAttribute('target', '_blank')
    expect(within(connect).getByLabelText('Token')).toBeInTheDocument()
    expect(screen.getByRole('region', { name: 'Where to get it' })).toBeInTheDocument()
  })

  it('?integrations=github on any page opens the GitHub card straight away', () => {
    show('/issues?app=2&integrations=github')
    expect(screen.getByRole('dialog', { name: 'GitHub' })).toBeInTheDocument()
  })

  it('closing keeps the page and its own query', async () => {
    const user = userEvent.setup()
    show('/issues?app=2&integrations=github')
    await user.keyboard('{Escape}')
    expect(where()).toBe('/issues?app=2')
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('the old Settings → Integrations address opens the pop-up; Settings has no such page', () => {
    expect(SETTINGS_SECTIONS.map((s) => s.id)).not.toContain('integrations')
    render(
      <RoleContext.Provider value>
        <MemoryRouter initialEntries={['/settings/integrations?open=github']}>
          <Routes>
            <Route path="/settings/:section" element={<SettingsPage />} />
            <Route path="/" element={<IntegrationsModal />} />
          </Routes>
          <Where />
        </MemoryRouter>
      </RoleContext.Provider>,
    )
    expect(where()).toBe('/?integrations=github')
    expect(screen.getByRole('dialog', { name: 'GitHub' })).toBeInTheDocument()
  })

  it('after the token is saved, the next step links a repo to each app', async () => {
    const user = userEvent.setup()
    show('/?integrations=github')
    const apps = screen.getByRole('region', { name: 'Next: link a repo to each app' })
    expect(apps).toHaveTextContent('2 of 3 apps have no repo yet')
    // Linked: its repo. Likely repo: one-click Link. No match: App settings.
    expect(within(apps).getByText('me/shop')).toBeInTheDocument()
    expect(within(apps).getByText('me/blog-site')).toBeInTheDocument()
    expect(linkRepo).not.toHaveBeenCalled()
    await user.click(within(apps).getByRole('button', { name: 'Link me/blog-site to Blog' }))
    expect(linkRepo).toHaveBeenCalledWith({ repo: 'me/blog-site' }, expect.anything())
    expect(
      within(apps).getByRole('link', { name: 'Pick Notes’s repo in App settings' }),
    ).toHaveAttribute('href', '/apps/3/settings#github-repo')
    // Notes has no likely repo and the token sees only two: maybe it lacks access.
    expect(
      within(apps).getByRole('link', { name: /Add it to your token’s repository access/ }),
    ).toHaveAttribute('href', 'https://github.com/settings/personal-access-tokens')
  })

  it('before the token is saved, the apps list only shows where each app stands', () => {
    GITHUB.connected = false
    show('/?integrations=github')
    const apps = screen.getByRole('region', { name: 'Your apps' })
    expect(apps).toHaveTextContent('Save the token first')
    expect(within(apps).queryByRole('button', { name: /Link/ })).toBeNull()
    expect(within(apps).getAllByText('No repo linked')).toHaveLength(2)
  })

  it('a member sees the cards and steps read-only', async () => {
    const user = userEvent.setup()
    show('/?integrations', undefined, false)
    expect(screen.getByText(/Admins only/)).toBeInTheDocument()
    expect(screen.queryByText('Connected')).toBeNull()
    expect(screen.queryByText(/connected$/)).toBeNull()
    await user.click(card('Google'))
    expect(screen.getByRole('region', { name: 'Where to get it' })).toBeInTheDocument()
    const connect = screen.getByRole('region', { name: 'Connect' })
    expect(connect).toHaveTextContent('An admin connects it.')
    expect(within(connect).queryByRole('button')).toBeNull()
  })

  it('shows a saved key after a fresh 2FA code, with Copy, and hides it after 30 seconds', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
    reveal.mutateAsync.mockRejectedValueOnce(new ApiError(403, 'that authenticator code is wrong'))
    reveal.mutateAsync.mockResolvedValueOnce('AIzaSECRET123')
    show('/?integrations=google')
    const connect = screen.getByRole('region', { name: 'Connect' })
    expect(connect).toHaveTextContent('Saved')
    expect(connect).not.toHaveTextContent('AIzaSECRET123')
    await user.click(within(connect).getByRole('button', { name: 'Show' }))
    const code = within(connect).getByLabelText(/current code from your authenticator app/)
    await user.type(code, '000000{Enter}')
    expect(await within(connect).findByRole('alert')).toHaveTextContent('code is wrong')
    await user.clear(code)
    await user.type(code, '123456')
    await user.click(within(connect).getByRole('button', { name: 'Show key' }))
    expect(reveal.mutateAsync).toHaveBeenLastCalledWith({ key: 'google_api_key', code: '123456' })
    expect(await within(connect).findByLabelText('Saved key')).toHaveTextContent('AIzaSECRET123')
    expect(within(connect).getByRole('button', { name: 'Copy' })).toBeInTheDocument()
    act(() => {
      vi.advanceTimersByTime(30_000)
    })
    expect(within(connect).queryByLabelText('Saved key')).toBeNull()
    expect(connect).not.toHaveTextContent('AIzaSECRET123')
    expect(within(connect).getByRole('button', { name: 'Show' })).toBeInTheDocument()
  })

  it('builds the Telegram address from the token and chat ID', () => {
    expect(telegramUrl(' bot123:ABC-def ', ' -100200 ')).toBe(
      'https://api.telegram.org/bot123:ABC-def/sendMessage?chat_id=-100200',
    )
  })

  it('names every channel in the delivery summary', () => {
    expect(deliveryText({ email: 'off', ntfy: 'sent', telegram: 'error: X', webhook: 'off' })).toBe(
      'ntfy sent, Telegram failed',
    )
  })

  it('counts Jira as connected only with its token and every required field', () => {
    const jira = INTEGRATIONS.find((it) => it.id === 'jira')!
    const secrets_set = { jira_api_token: true }
    const values = {
      jira_site: 'https://acme.atlassian.net',
      jira_email: 'me@acme.example',
      jira_project_key: '',
    }
    expect(isConnected(jira, { secrets_set, values })).toBe(false)
    expect(isConnected(jira, { secrets_set, values: { ...values, jira_project_key: 'SEC' } })).toBe(
      true,
    )
  })

  it('names the permissions the sync really needs on the tracker cards', () => {
    const steps = (id: string) =>
      INTEGRATIONS.find((it) => it.id === id)!.steps.map((s) => s.code ?? '')
    expect(steps('jira')).toContain('read:jira-work, write:jira-work')
    expect(steps('linear')).toContain('Read, Write')
  })

  it('says on the Slack card where the webhook address is, in its steps', () => {
    show('/?integrations=slack')
    const steps = within(screen.getByRole('region', { name: 'Where to get it' }))
    expect(steps.getByText(/open Incoming Webhooks and turn it on/)).toBeInTheDocument()
    expect(
      steps.getByText(/Add New Webhook to Workspace, pick the channel, then copy the Webhook URL/),
    ).toBeInTheDocument()
    const slack = INTEGRATIONS.find((it) => it.id === 'slack')!
    expect(slack.intro).toBeUndefined()
    expect(slack.note).toBe('One webhook is one channel.')
  })
})
