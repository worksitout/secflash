// Tests for the New scan pop-up: the estimate helper, the surface step, the master–detail picker
// (the list checkbox is the only toggle), attack checks warning in their detail, the one ZAP row
// (passive or active, queued once) and its options, the load test's firewall note and its start
// values (the app's defaults), the Lighthouse (speed) options being sent, and the header's close
// button staying clear of a long app name, and linking a repo for Code (GitHub not connected, the
// suggested repo and Link, a member, an app that has one), a repo-only app getting the code
// scan only, attack-style checks that can't be picked where the plan leaves them out, Accounts
// (the logged-in visit) locked until both test accounts are set, and the ZAP ticks' App settings
// links.
// Uses: vitest, @testing-library/react, NewScanDialog, AdminOnly (RoleContext), lib/scanChecks.
// Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { RoleContext } from '@/components/AdminOnly'
import { Dialog } from '@/components/ui/dialog'
import { firewallSeen } from '@/components/LoadTestFirewallNote'
import { estimate } from '@/lib/scanChecks'
import { NewScanDialog } from './NewScanDialog'
import { optionTexts, pickOption } from '@/test/select'

const mutate = vi.fn()
const APPS: ({ id: number; name: string; repo: string | null } & Record<string, unknown>)[] = [
  {
    id: 1,
    name: 'shop',
    url: 'https://shop.example',
    status: 'active',
    project_id: 1,
    repo: 'me/shop',
    graphql_url: 'https://shop.example/graphql',
    load_max_users: 120,
    load_seconds: 90,
  },
  {
    id: 2,
    name: 'norepo',
    url: 'https://norepo.example',
    status: 'active',
    project_id: 1,
    repo: null,
  },
  {
    id: 3,
    name: 'a-really-long-app-name-for-the-marketing-site-of-greenleaf.test',
    url: 'https://greenleaf.test',
    status: 'active',
    project_id: 1,
    repo: 'me/greenleaf',
  },
  {
    id: 4,
    name: 'postboard',
    url: null,
    host: null,
    status: 'active',
    project_id: 1,
    repo: 'me/postboard',
  },
]
// The latest raw results and scans per app id, for the load test's firewall note.
const RESULTS: Record<number, { source: string; data: Record<string, unknown> }[]> = {
  1: [
    {
      source: 'waf_present',
      data: { detected: true, title: 'Vercel Firewall', evidence: { firewall: 'Vercel Firewall' } },
    },
  ],
  2: [{ source: 'waf_present', data: { detected: false, title: 'No web firewall' } }],
}
// Saving a repo: the real hook refetches the apps; here it sets the repo on APPS and the test
// re-renders.
const updateMutate = vi.fn(
  (body: { repo: string }, opts?: { onSuccess?: (a: unknown) => void }) => {
    APPS[1].repo = body.repo
    opts?.onSuccess?.({ ...APPS[1] })
  },
)

// The Speed page list: the saved home page, a found page, and a legal page (unticked at first).
const SPEED_PAGES = {
  pages: [
    { url: 'https://shop.example/', label: 'Home', source: 'saved', legal: false },
    { url: 'https://shop.example/pricing', label: '', source: 'links', legal: false },
    { url: 'https://shop.example/privacy', label: '', source: 'links', legal: true },
  ],
  total: 3,
  max: 20,
  out_of_scope: 0,
}
vi.mock('@/api/hooks', () => ({
  useApps: () => ({ data: APPS }),
  useSpeedPages: (_id: number, enabled: boolean) => ({
    data: enabled ? SPEED_PAGES : undefined,
    isLoading: false,
    isError: false,
  }),
  useStartScan: () => ({ mutate, isPending: false }),
  useAppResults: (id: number) => ({ data: RESULTS[id] ?? [] }),
  useScans: () => ({ data: [] }),
  useUpdateApp: () => ({ mutate: updateMutate, isPending: false }),
}))
// Whether the plan leaves attack-style checks out, per test.
const PLAN = { attacksOff: false }
vi.mock('@/api/hooks-limits', () => ({ useAttackChecksOff: () => PLAN.attacksOff }))
// Whether a GitHub token is saved (Integrations), per test.
const GITHUB = { connected: true }
vi.mock('@/api/hooks-alerts', () => ({
  useSettings: () => ({
    isLoading: false,
    data: { values: {}, secrets_set: { github_token: GITHUB.connected } },
  }),
  useSaveSettings: () => ({ mutateAsync: vi.fn() }),
  useIntegrationTest: () => ({ mutateAsync: vi.fn() }),
}))
// The repos the token can read, per test.
const REPOS_DEFAULT = [
  { full_name: 'me/blog', default_branch: 'main', private: false, homepage: '' },
  { full_name: 'me/norepo-web', default_branch: 'main', private: true, homepage: '' },
]
const GH_REPOS = { data: REPOS_DEFAULT as Record<string, unknown>[] }
vi.mock('@/api/hooks-projects', () => ({
  useGithubRepos: () => ({ isLoading: false, isError: false, data: GH_REPOS.data }),
}))
vi.mock('@/api/hooks-repos', () => ({
  useRepos: () => ({ isLoading: false, isError: false, data: GH_REPOS.data }),
}))
// Whether both test accounts are set (the logged-in visit), per test. Only read when enabled.
const ACCOUNTS = { ready: false }
vi.mock('@/api/hooks-test-accounts', () => ({
  useTestAccounts: (_id: number, enabled: boolean) => ({
    data: enabled ? { a: null, b: null, ready: ACCOUNTS.ready } : undefined,
  }),
}))

function openDialog() {
  return render(
    <MemoryRouter>
      <Dialog open>
        <NewScanDialog appId={1} onDone={() => undefined} />
      </Dialog>
    </MemoryRouter>,
  )
}

/** The pop-up for app 2 (no repo), as an admin or a member. */
function noRepoDialog(admin = true) {
  const tree = () => (
    <MemoryRouter>
      <RoleContext.Provider value={admin}>
        <Dialog open>
          <NewScanDialog appId={2} onDone={() => undefined} />
        </Dialog>
      </RoleContext.Provider>
    </MemoryRouter>
  )
  const r = render(tree())
  return { ...r, refetch: () => r.rerender(tree()) }
}

afterEach(() => {
  APPS[1].repo = null
  GITHUB.connected = true
  GH_REPOS.data = REPOS_DEFAULT
  ACCOUNTS.ready = false
})

// Many clicks through a big dialog: the default 5 s is too tight when the whole suite runs at once.
describe('New report', { timeout: 30_000 }, () => {
  it('Code with no repo and GitHub not connected: the token step shows right there', () => {
    GITHUB.connected = false
    noRepoDialog()
    expect(screen.getByRole('checkbox', { name: /Code/ })).toBeDisabled()
    expect(screen.getByLabelText('Token')).toHaveAttribute('type', 'password')
    expect(screen.getByRole('button', { name: 'Save and test' })).toBeDisabled()
    expect(screen.queryByRole('link', { name: /Integrations/ })).toBeNull()
    expect(screen.queryByRole('combobox', { name: /Link this app’s repo/ })).toBeNull()
  })

  it('Code with no repo and GitHub connected: suggests the repo, Link unlocks Code', async () => {
    const user = userEvent.setup()
    const { refetch } = noRepoDialog()
    expect(screen.getByRole('checkbox', { name: /Code/ })).toBeDisabled()
    // norepo.example ↔ me/norepo-web, preselected and marked; nothing saved yet.
    const pick = screen.getByRole('combobox', { name: /Link this app’s repo/ })
    expect(pick).toHaveAttribute('data-value', 'me/norepo-web')
    expect(screen.getByText(/Looks like this one/)).toBeInTheDocument()
    expect(updateMutate).not.toHaveBeenCalled()
    // The person can pick another one; Link saves exactly what is picked.
    await pickOption(user, pick, 'me/blog')
    expect(screen.queryByText(/Looks like this one/)).toBeNull()
    await pickOption(user, pick, 'me/norepo-web')
    await user.click(screen.getByRole('button', { name: /Link/ }))
    expect(updateMutate).toHaveBeenCalledWith(
      { repo: 'me/norepo-web', repo_host: 'github' },
      expect.anything(),
    )
    refetch() // the apps list comes back with the repo
    const code = screen.getByRole('checkbox', { name: /Code/ })
    expect(code).toBeEnabled()
    expect(code).toBeChecked() // no surface picked by hand: Code follows the app's default
    expect(screen.queryByRole('combobox', { name: /Link this app’s repo/ })).toBeNull()
  })

  it('marks an empty repo, never suggests it, and says how to add a missing one', async () => {
    GH_REPOS.data = [
      { full_name: 'me/norepo', default_branch: 'main', private: true, homepage: '', empty: true },
      { full_name: 'me/blog', default_branch: 'main', private: false, homepage: '' },
    ]
    noRepoDialog()
    const pick = screen.getByRole('combobox', { name: /Link this app’s repo/ })
    expect(pick).toHaveAttribute('data-value', '') // the name matches, but there is nothing to scan
    expect(await optionTexts(userEvent, pick)).toContain('me/norepo (private) (empty)')
    await userEvent.keyboard('{Escape}')
    expect(screen.queryByText(/Looks like this one/)).toBeNull()
    expect(
      screen.getByRole('link', { name: /Add it to your token’s repository access on GitHub/ }),
    ).toHaveAttribute('href', 'https://github.com/settings/personal-access-tokens')
  })

  it('picking an empty repo says there is nothing to scan', async () => {
    const user = userEvent.setup()
    GH_REPOS.data = [
      { full_name: 'me/norepo-web', default_branch: 'main', private: false, homepage: '' },
      { full_name: 'me/old', default_branch: 'main', private: false, homepage: '', empty: true },
    ]
    noRepoDialog()
    // A suggestion exists: no "don't see it" hint.
    expect(screen.queryByText(/Don’t see the right repo/)).toBeNull()
    await pickOption(user, screen.getByRole('combobox', { name: /Link this app’s repo/ }), 'me/old')
    expect(screen.getByText(/This repo is empty: nothing to scan/)).toBeInTheDocument()
  })

  it('Code with no repo, as a member: an admin has to link it', () => {
    noRepoDialog(false)
    expect(screen.getByText(/An admin has to link it/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Link/ })).toBeNull()
  })

  it('a repo-only app gets the code scan only', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <Dialog open>
          <NewScanDialog appId={4} onDone={() => undefined} />
        </Dialog>
      </MemoryRouter>,
    )
    expect(screen.getByRole('checkbox', { name: /Website/ })).toBeDisabled()
    expect(screen.getByRole('checkbox', { name: /Website/ })).not.toBeChecked()
    expect(screen.getByText(/This app has no website address/)).toBeInTheDocument()
    expect(screen.getByRole('checkbox', { name: /Code/ })).toBeChecked()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    expect(screen.queryByRole('checkbox', { name: 'Site basics' })).toBeNull()
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    expect(mutate.mock.calls.at(-1)![0].kinds).toEqual(['code_scan'])
  })

  it('Code with a repo: no repo picker, Code is on', () => {
    openDialog()
    expect(screen.getByRole('checkbox', { name: /Code/ })).toBeChecked()
    expect(screen.queryByRole('combobox', { name: /Link this app’s repo/ })).toBeNull()
    expect(screen.queryByText(/GitHub isn’t connected/)).toBeNull()
  })

  it('a long app name truncates in the header and never covers the close button', async () => {
    const onOpenChange = vi.fn()
    const long = APPS[2].name
    render(
      <MemoryRouter>
        <Dialog open onOpenChange={onOpenChange}>
          <NewScanDialog appId={3} onDone={() => undefined} />
        </Dialog>
      </MemoryRouter>,
    )
    const header = screen.getByRole('heading', { name: 'New report' }).closest('header')!
    const close = screen.getByRole('button', { name: 'Close' })
    // One X, in the header row's flow after the pill (not absolutely positioned over it).
    expect(screen.getAllByRole('button', { name: 'Close' })).toHaveLength(1)
    expect(header).toContainElement(close)
    expect(close.className).not.toMatch(/absolute/)
    const pill = screen.getByTitle(long)
    expect(pill.compareDocumentPosition(close) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(pill.className).toMatch(/min-w-0/)
    expect(within(pill).getByText(long).className).toMatch(/truncate/)
    expect(close.className).toMatch(/shrink-0/)
    await userEvent.click(close)
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })

  it('estimates time for the picked checks', () => {
    expect(estimate(['headers', 'tls', 'email_dns'])).toBe('under a minute')
    expect(estimate(['speed', 'exposed'])).toBe('about 4 min')
    expect(estimate([])).toBe('nothing picked')
  })

  it('step 1 offers the app surfaces; Server is not offered', () => {
    openDialog()
    expect(screen.getByRole('checkbox', { name: /Website/ })).toBeEnabled()
    expect(screen.queryByRole('checkbox', { name: /^Site/ })).toBeNull() // one with Pages now
    expect(screen.queryByRole('checkbox', { name: /^Pages/ })).toBeNull()
    expect(screen.getByRole('checkbox', { name: /Code/ })).toBeEnabled() // app 1 has a repo
    expect(screen.queryByRole('checkbox', { name: /Server/ })).toBeNull() // own page: /servers
    expect(screen.queryByText(/coming soon/i)).toBeNull()
  })

  it('Accounts is locked until both test accounts are set, with a link to set them', async () => {
    const onDone = vi.fn()
    render(
      <MemoryRouter>
        <Dialog open>
          <NewScanDialog appId={1} onDone={onDone} />
        </Dialog>
      </MemoryRouter>,
    )
    const accounts = screen.getByRole('checkbox', { name: /Accounts/ })
    expect(accounts).toBeDisabled()
    expect(accounts).not.toBeChecked()
    expect(screen.getByText(/can one account read another’s data/)).toBeInTheDocument()
    const link = screen.getByRole('link', { name: 'Set them in App settings' })
    expect(link).toHaveAttribute('href', '/apps/1/settings#test-accounts')
    await userEvent.click(link)
    expect(onDone).toHaveBeenCalled() // the pop-up closes on the way there
  })

  it('with both test accounts set, Accounts is ticked and runs the logged-in visit', async () => {
    ACCOUNTS.ready = true
    const user = userEvent.setup()
    openDialog()
    const accounts = screen.getByRole('checkbox', { name: /Accounts/ })
    expect(accounts).toBeEnabled()
    expect(accounts).toBeChecked() // on by default, like a full report
    expect(screen.queryByRole('link', { name: 'Set them in App settings' })).toBeNull()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    expect(screen.getByRole('checkbox', { name: 'Logged-in visit' })).toBeChecked()
    await user.click(screen.getByRole('button', { name: /Logged-in visit/ }))
    expect(screen.getByText(/GET only/)).toBeInTheDocument()
    expect(screen.getAllByText('only looks').length).toBeGreaterThan(0)
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    expect(mutate.mock.calls.at(-1)![0].kinds).toContain('access_check')
  })

  it('unticking Accounts leaves the logged-in visit out', async () => {
    ACCOUNTS.ready = true
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('checkbox', { name: /Accounts/ }))
    await user.click(screen.getByRole('button', { name: /Next/ }))
    expect(screen.queryByRole('checkbox', { name: 'Logged-in visit' })).toBeNull()
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    expect(mutate.mock.calls.at(-1)![0].kinds).not.toContain('access_check')
  })

  it('a member never reads the test accounts: Accounts stays locked', () => {
    ACCOUNTS.ready = true
    render(
      <MemoryRouter>
        <RoleContext.Provider value={false}>
          <Dialog open>
            <NewScanDialog appId={1} onDone={() => undefined} />
          </Dialog>
        </RoleContext.Provider>
      </MemoryRouter>,
    )
    expect(screen.getByRole('checkbox', { name: /Accounts/ })).toBeDisabled()
  })

  it('an app with no website is never offered Accounts', () => {
    ACCOUNTS.ready = true
    render(
      <MemoryRouter>
        <Dialog open>
          <NewScanDialog appId={4} onDone={() => undefined} />
        </Dialog>
      </MemoryRouter>,
    )
    expect(screen.queryByRole('checkbox', { name: /Accounts/ })).toBeNull()
  })

  it('puts two options to a row on step 1', () => {
    openDialog()
    const option = screen.getByRole('checkbox', { name: /Website/ }).closest('label')!
    expect(option.parentElement!.parentElement).toHaveClass('grid-cols-2')
  })

  it('Website keeps the exact Site and Pages checks choosable on step 2', async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    // Both of the old surfaces' checks, each its own tick.
    expect(screen.getByRole('checkbox', { name: 'Site basics' })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: 'Page visit' })).toBeChecked()
    await user.click(screen.getByRole('checkbox', { name: 'Site basics' }))
    await user.click(screen.getByRole('checkbox', { name: 'Lighthouse report' }))
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    const kinds = mutate.mock.calls.at(-1)![0].kinds
    expect(kinds).toContain('page_visit')
    expect(kinds).not.toContain('headers')
    expect(kinds).not.toContain('speed')
  })

  it('unticking Website leaves only the other surfaces', async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('checkbox', { name: /Website/ }))
    expect(screen.getByRole('checkbox', { name: /Website/ })).not.toBeChecked()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    expect(screen.queryByRole('checkbox', { name: 'Site basics' })).toBeNull()
    expect(screen.queryByRole('checkbox', { name: 'Page visit' })).toBeNull()
    expect(screen.getByRole('checkbox', { name: 'Code scan' })).toBeChecked()
  })

  it('step 2 bundles the light checks and ticks them on by default', async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    // The light site checks are folded into one "Site basics" toggle (on by default)...
    expect(screen.getByRole('checkbox', { name: 'Site basics' })).toBeChecked()
    // ...and listed in its detail pane, not as separate toggles.
    expect(screen.queryByRole('checkbox', { name: 'Security headers' })).toBeNull()
    expect(screen.getAllByText('Security headers').length).toBeGreaterThan(0)
    expect(screen.getByText('Lookalike domains')).toBeInTheDocument()
  })

  it('the list checkbox is the only on/off control: the detail pane has no switch', async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    expect(screen.queryAllByRole('switch')).toHaveLength(0)
    await user.click(screen.getByRole('button', { name: /Lighthouse report/ }))
    expect(screen.queryAllByRole('switch')).toHaveLength(0)
    expect(screen.getByText('in this report')).toBeInTheDocument()
    // Unticking it in the list is reflected in the detail pane.
    await user.click(screen.getByRole('checkbox', { name: 'Lighthouse report' }))
    expect(screen.getByText(/not picked/)).toBeInTheDocument()
  })

  it('attack checks are selectable and show a warning in their detail', async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    expect(screen.getByRole('checkbox', { name: 'Load test' })).toBeEnabled()
    await user.click(screen.getByRole('button', { name: /Load test/ }))
    expect(screen.getByText(/You are responsible for how they are used/)).toBeInTheDocument()
  })

  it('where the plan leaves attack checks out, they are listed but never picked', async () => {
    PLAN.attacksOff = true
    try {
      const user = userEvent.setup()
      openDialog()
      await user.click(screen.getByRole('button', { name: /Next/ }))
      const load = screen.getByRole('checkbox', { name: 'Load test' })
      expect(load).toBeDisabled()
      expect(load).not.toBeChecked()
      await user.click(screen.getByRole('button', { name: /Load test/ }))
      expect(screen.getByText('Not part of this plan.')).toBeInTheDocument()
      expect(screen.queryByText(/You are responsible for how they are used/)).toBeNull()
      // ZAP's passive scan still runs; its active attacks can't be ticked.
      await user.click(screen.getByRole('checkbox', { name: 'ZAP' }))
      await user.click(screen.getByRole('button', { name: /^ZAP/ }))
      expect(screen.getByRole('checkbox', { name: 'Also run active attacks' })).toBeDisabled()
      await user.click(screen.getByRole('button', { name: /Run report/ }))
      const arg = mutate.mock.calls.at(-1)![0]
      expect(arg.kinds).toContain('zap_baseline')
      for (const attack of ['zap_full', 'load_test', 'api_test', 'kev_check']) {
        expect(arg.kinds).not.toContain(attack)
      }
    } finally {
      PLAN.attacksOff = false
    }
  })

  it('offers ZAP as one row, passive by default, queuing only zap_baseline', async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    expect(screen.queryByRole('checkbox', { name: /ZAP full scan|ZAP baseline/ })).toBeNull()
    await user.click(screen.getByRole('checkbox', { name: 'ZAP' }))
    await user.click(screen.getByRole('button', { name: /^ZAP/ }))
    expect(screen.getByRole('checkbox', { name: 'Passive scan' })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: 'Also run active attacks' })).not.toBeChecked()
    // No attack warning and no active-only options while it only looks.
    expect(screen.queryByText(/You are responsible for how they are used/)).toBeNull()
    expect(screen.queryByText('Attack strength')).toBeNull()
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    const arg = mutate.mock.calls.at(-1)![0]
    expect(arg.kinds).toContain('zap_baseline')
    expect(arg.kinds).not.toContain('zap_full')
    expect(arg.kinds).not.toContain('zap')
    expect(arg.options.zap_baseline.strength).toBeUndefined()
    expect(arg.options.zap_full).toBeUndefined()
  })

  it('ZAP with active attacks warns, shows attack options and runs ZAP once', async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await user.click(screen.getByRole('button', { name: /^ZAP/ }))
    // Ticking active attacks turns ZAP on and implies the passive scan.
    await user.click(screen.getByRole('checkbox', { name: 'Also run active attacks' }))
    expect(screen.getByRole('checkbox', { name: 'ZAP' })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: 'Passive scan' })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: 'Passive scan' })).toBeDisabled()
    expect(screen.getByText(/You are responsible for how they are used/)).toBeInTheDocument()
    expect(screen.getByText('Attack strength')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'High' }))
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    const arg = mutate.mock.calls.at(-1)![0]
    expect(arg.kinds.filter((k: string) => k.startsWith('zap'))).toEqual(['zap_full'])
    expect(arg.options.zap_full.strength).toBe('high')
    expect(arg.options.zap_baseline).toBeUndefined()
  })

  it('sends the ZAP speed, tech stack and report options; active-only ones only with attacks', async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await user.click(screen.getByRole('checkbox', { name: 'ZAP' }))
    await user.click(screen.getByRole('button', { name: /^ZAP/ }))
    // Gentle is the default speed; each choice explains itself.
    expect(screen.getByRole('button', { name: 'Gentle' })).toHaveAttribute('aria-pressed', 'true')
    expect(screen.getByText(/Safe for a live site/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Normal', pressed: false }))
    await user.click(screen.getByRole('button', { name: 'Only sure findings' }))
    expect(screen.getByRole('checkbox', { name: 'Everything (not sure)' })).toBeChecked()
    await user.click(screen.getByRole('checkbox', { name: 'SQL Server' }))
    expect(screen.getByRole('checkbox', { name: 'Everything (not sure)' })).not.toBeChecked()
    // What to test for and the GraphQL import belong to the active scan only.
    expect(screen.queryByRole('checkbox', { name: 'Database injection' })).toBeNull()
    expect(screen.queryByRole('checkbox', { name: 'Import the GraphQL schema' })).toBeNull()
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    const passive = mutate.mock.calls.at(-1)![0].options.zap_baseline
    expect(passive.speed).toBe('normal')
    expect(passive.sensitivity).toBe('sure')
    expect(passive.tech).not.toContain('mssql')
    expect(passive.tech).toContain('postgresql')
    expect(passive.tests).toBeUndefined()

    await user.click(screen.getByRole('checkbox', { name: 'Also run active attacks' }))
    await user.click(screen.getByRole('checkbox', { name: 'Cross-site scripting' }))
    await user.click(screen.getByRole('checkbox', { name: 'Import the GraphQL schema' }))
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    const full = mutate.mock.calls.at(-1)![0].options.zap_full
    expect(full.tests).not.toContain('xss')
    expect(full.tests).toContain('database')
    expect(full.import_graphql).toBe(true)
  })

  it('login and imports need App settings first, and link to the block that sets them', async () => {
    const user = userEvent.setup()
    const onDone = vi.fn()
    render(
      <MemoryRouter>
        <Dialog open>
          <NewScanDialog appId={2} onDone={onDone} />
        </Dialog>
      </MemoryRouter>,
    )
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await user.click(screen.getByRole('button', { name: /^ZAP/ }))
    await user.click(screen.getByRole('checkbox', { name: 'Also run active attacks' }))
    const graphql = screen.getByRole('checkbox', { name: 'Import the GraphQL schema' })
    expect(graphql).toBeDisabled()
    expect(graphql).toHaveAccessibleDescription('Set a GraphQL endpoint in App settings first.')
    expect(screen.getByRole('checkbox', { name: /Scan behind login/ })).toBeDisabled()
    expect(screen.getByRole('checkbox', { name: 'Import the OpenAPI file' })).toBeDisabled()
    const links = screen.getAllByRole('link', { name: 'App settings' })
    expect(links.map((l) => l.getAttribute('href'))).toEqual([
      '/apps/2/settings#test-login',
      '/apps/2/settings#api-files',
      '/apps/2/settings#api-files',
    ])
    await user.click(links[0])
    expect(onDone).toHaveBeenCalled()
  })

  it('warns in the load test pane when a firewall sits in front of the app', async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await user.click(screen.getByRole('button', { name: /Load test/ }))
    // Not ticked yet: no note.
    expect(screen.queryByText('This site is behind a firewall')).toBeNull()
    await user.click(screen.getByRole('checkbox', { name: 'Load test' }))
    expect(screen.getByText('This site is behind a firewall')).toBeInTheDocument()
    expect(screen.getByText(/Vercel Firewall sits in front of this app/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'How to do that' })).toHaveAttribute(
      'href',
      '/docs/host-firewall-blocks',
    )
  })

  it('reads a firewall from waf_present or from a block in the last scan', () => {
    expect(firewallSeen([], {})).toBeNull()
    expect(firewallSeen([{ source: 'waf_present', data: { detected: false } }], null)).toBeNull()
    const blocked = { host_blocked: { vendor: 'Cloudflare', kind: 'challenge', evidence: 'cf' } }
    expect(firewallSeen([], blocked)).toEqual({ firewall: '', blockedBy: 'Cloudflare' })
    const unnamed = { host_blocked: { vendor: '', kind: 'rate_limit', evidence: '429' } }
    expect(firewallSeen(undefined, unnamed)?.blockedBy).toBe('the host')
  })

  it("starts the load test from the app's own defaults", async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await user.click(screen.getByRole('checkbox', { name: 'Load test' }))
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    const arg = mutate.mock.calls.at(-1)![0]
    expect(arg.options.load_test).toEqual({ users: 120, seconds: 90, spawn_rate: 5 })
  })

  it('no firewall note when the latest results show none', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <Dialog open>
          <NewScanDialog appId={2} onDone={() => undefined} />
        </Dialog>
      </MemoryRouter>,
    )
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await user.click(screen.getByRole('checkbox', { name: 'Load test' }))
    await user.click(screen.getByRole('button', { name: /Load test/ }))
    expect(screen.queryByText('This site is behind a firewall')).toBeNull()
  })

  it('unticking passive turns ZAP off', async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await user.click(screen.getByRole('checkbox', { name: 'ZAP' }))
    await user.click(screen.getByRole('button', { name: /^ZAP/ }))
    await user.click(screen.getByRole('checkbox', { name: 'Passive scan' }))
    expect(screen.getByRole('checkbox', { name: 'ZAP' })).not.toBeChecked()
  })

  it('sends Lighthouse (speed) device and report options', async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    // Lighthouse is on by default; select it to configure, then tweak and start.
    await user.click(screen.getByRole('button', { name: /Lighthouse report/ }))
    await user.click(screen.getByRole('button', { name: /desktop/i }))
    await user.click(screen.getByRole('checkbox', { name: 'Accessibility' }))
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    const arg = mutate.mock.calls.at(-1)![0]
    expect(arg.options.speed.strategy).toBe('desktop')
    expect(arg.options.speed.categories).toEqual(['performance', 'best-practices'])
    // The legal page starts unticked, so it isn't sent.
    expect(arg.options.speed.pages).toEqual([
      'https://shop.example/',
      'https://shop.example/pricing',
    ])
  })

  it('sends the pages ticked in the Speed section, and needs at least one', async () => {
    const user = userEvent.setup()
    openDialog()
    await user.click(screen.getByRole('button', { name: /Next/ }))
    await user.click(screen.getByRole('button', { name: /Lighthouse report/ }))
    expect(screen.getByRole('checkbox', { name: '/privacy' })).not.toBeChecked()
    await user.click(screen.getByRole('checkbox', { name: '/privacy' }))
    await user.click(screen.getByRole('checkbox', { name: '/' }))
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    let arg = mutate.mock.calls.at(-1)![0]
    expect(arg.options.speed.pages).toEqual([
      'https://shop.example/pricing',
      'https://shop.example/privacy',
    ])
    await user.click(screen.getByRole('checkbox', { name: '/pricing' }))
    await user.click(screen.getByRole('checkbox', { name: '/privacy' }))
    expect(screen.getByRole('alert')).toHaveTextContent('Tick at least one page')
    expect(screen.getByRole('button', { name: /Run report/ })).toBeDisabled()
    await user.click(screen.getByRole('checkbox', { name: '/pricing' }))
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    arg = mutate.mock.calls.at(-1)![0]
    expect(arg.options.speed.pages).toEqual(['https://shop.example/pricing'])
  })

  it('opens on the checks with the given kinds ticked ("Run them"), never an attack', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <Dialog open>
          <NewScanDialog
            appId={1}
            initialKinds={['page_visit', 're_probe', 'zap_full', 'load_test']}
            onDone={() => undefined}
          />
        </Dialog>
      </MemoryRouter>,
    )
    // Step 2 straight away, with only those checks on (no Site basics default).
    expect(screen.getByRole('checkbox', { name: 'Site basics' })).not.toBeChecked()
    expect(screen.getByRole('checkbox', { name: /Page visit/ })).toBeChecked()
    await user.click(screen.getByRole('button', { name: /Run report/ }))
    const arg = mutate.mock.calls.at(-1)![0]
    // ZAP comes back passive only; the load test isn't pre-ticked.
    expect(arg.kinds).toEqual(['zap_baseline', 'page_visit', 're_probe'])
  })
})
