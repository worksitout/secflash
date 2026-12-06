// Tests for App settings: the six sections with the jump list, Pause saying it stops uptime too,
// two short fields per row saving only their own fields, the load test defaults, the repo block's
// suggested repo, GitHub issues (on for a private repo, refused for a public one), and the
// unsaved-changes guard (leaving in the app asks first; reloading triggers the browser's prompt).
// Uses: vitest, @testing-library/react, react-router (memory data router), AppSettingsPage (hooks
// and app context mocked).
// Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Link, RouterProvider, createMemoryRouter } from 'react-router'
import type { App } from '@/api/types'
import AppSettingsPage from './AppSettingsPage'
import { pickOption } from '@/test/select'

const update = {
  mutate: vi.fn(),
  mutateAsync: vi.fn(async (_body: Record<string, unknown>) => app),
  isPending: false,
}
const action = { mutate: vi.fn(), isPending: false }
vi.mock('./UploadsBlock', () => ({ UploadsBlock: () => null }))
vi.mock('@/api/hooks-deploy', () => ({
  useDeployHook: () => ({ data: { set: false } }),
  useMakeDeployHook: () => ({ mutate: vi.fn(), isPending: false }),
  useRevokeDeployHook: () => ({ mutate: vi.fn(), isPending: false }),
}))

vi.mock('@/api/hooks', () => ({
  useUpdateApp: () => update,
  useDiscover: () => ({ mutate: vi.fn(), isPending: false, isSuccess: false, data: undefined }),
  useAppAction: () => action,
  useDeleteApp: () => ({ mutate: vi.fn(), isPending: false }),
  useApps: () => ({ data: [] }),
  useMe: () => ({ data: { id: 1, is_admin: true } }),
}))
// The two accounts of the logged-in visit have their own tests (TestAccountsBlock).
vi.mock('@/api/hooks-test-accounts', () => ({
  useTestAccounts: () => ({ data: { a: null, b: null, ready: false } }),
  useSaveTestAccount: () => ({ mutate: vi.fn(), isPending: false }),
  useRemoveTestAccount: () => ({ mutate: vi.fn(), isPending: false }),
}))
// The DMARC reports mailbox has its own tests (DmarcMailboxBlock).
vi.mock('@/api/hooks-dmarc', () => ({
  useDmarcMailbox: () => ({ data: null, isLoading: false }),
  useSaveDmarcMailbox: () => ({ mutate: vi.fn(), isPending: false }),
  useTestDmarcMailbox: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock('@/api/hooks-apps', () => ({
  useCreatePreview: () => ({ mutate: vi.fn(), isPending: false }),
  useKeepPreview: () => ({ mutate: vi.fn(), isPending: false }),
  useDuplicateApp: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => ({ data: [{ id: 1, name: 'My apps' }] }),
  useGithubRepos: () => ({ data: REPOS, isLoading: false, isError: false }),
}))
vi.mock('@/api/hooks-repos', () => ({
  useRepos: () => ({ data: REPOS, isLoading: false, isError: false }),
}))
// The repos the token can read, per test (RepoBlock's suggestion).
let REPOS: { full_name: string; default_branch: string; private: boolean }[] = []
afterEach(() => {
  REPOS = []
})

const app = {
  id: 4,
  name: 'Shop',
  url: 'https://shop.example',
  host: 'shop.example',
  status: 'active',
  project_id: 1,
  schedule_hours: 0,
  allowed_ports: [],
  dkim_selectors: [],
  pages: [],
  repo: null,
  repo_branch: null,
  scope_include: '',
  scope_exclude: '',
  test_login_url: '',
  test_login_user: '',
  test_login_type: 'form',
  test_login_set: false,
  openapi_path: '',
  graphql_url: '',
  load_max_users: 100,
  load_seconds: 60,
  last_scan_at: null,
} as unknown as App
vi.mock('./AppLayout', () => ({ useAppContext: () => app }))

function show() {
  // A data router, as in the app (App.tsx's DataRouter): the guard's useBlocker needs one.
  const router = createMemoryRouter(
    [
      {
        path: '/apps/4/settings',
        element: (
          <>
            <Link to="/apps">All apps</Link>
            <AppSettingsPage />
          </>
        ),
      },
      { path: '/apps', element: <p>Apps list</p> },
    ],
    { initialEntries: ['/apps/4/settings'] },
  )
  render(<RouterProvider router={router} />)
  return router
}

describe('App settings', () => {
  it('groups the settings in six sections with a jump list', () => {
    show()
    const nav = screen.getByRole('navigation', { name: 'Settings sections' })
    const names = [
      'General',
      'Scanning',
      'Previews',
      'Test login',
      'Email and domain',
      'Danger zone',
    ]
    expect(
      within(nav)
        .getAllByRole('link')
        .map((a) => a.textContent),
    ).toEqual(names)
    for (const name of names) expect(screen.getByRole('region', { name })).toBeInTheDocument()
    expect(within(nav).getByRole('link', { name: 'Scanning' })).toHaveAttribute('href', '#scanning')
    // The list sits in its own panel and marks the section being read (the first, at the top).
    expect(nav.firstElementChild).toHaveClass('surface')
    expect(within(nav).getByRole('link', { name: 'General' })).toHaveAttribute(
      'aria-current',
      'location',
    )
  })

  it('says Pause stops uptime monitoring too', () => {
    show()
    const monitoring = screen.getByRole('group', { name: 'Monitoring' })
    expect(within(monitoring).getByText(/Pause stops uptime monitoring/)).toBeInTheDocument()
    expect(within(monitoring).getByRole('button', { name: /Pause/ })).toBeEnabled()
  })

  it('saves the schedule and ports block on its own', async () => {
    const user = userEvent.setup()
    show()
    const block = screen.getByRole('group', { name: 'Schedule and ports' })
    await user.type(within(block).getByLabelText('Extra allowed ports'), '8080, 8443')
    await user.click(within(block).getByRole('button', { name: 'Save' }))
    expect(update.mutate.mock.calls.at(-1)![0]).toEqual({
      schedule_hours: 0,
      allowed_ports: [8080, 8443],
    })
  })

  it('keeps the load test defaults within their caps', async () => {
    const user = userEvent.setup()
    show()
    const block = screen.getByRole('group', { name: 'Load test defaults' })
    expect(within(block).getByLabelText('Peak visitors')).toHaveAttribute('max', '200')
    expect(within(block).getByLabelText('Seconds')).toHaveAttribute('max', '120')
    const users = within(block).getByLabelText('Peak visitors')
    await user.clear(users)
    await user.type(users, '150')
    await user.click(within(block).getByRole('button', { name: 'Save' }))
    expect(update.mutateAsync.mock.calls.at(-1)![0]).toEqual({
      load_max_users: 150,
      load_seconds: 60,
    })
  })

  // Several user steps through a data router: slow under the full parallel run, like the New scan tests.
  it(
    'asks before leaving with unsaved edits, and lets you stay or go',
    { timeout: 30_000 },
    async () => {
      const user = userEvent.setup()
      const router = show()
      // Nothing typed yet: leaving just leaves.
      await user.click(screen.getByRole('link', { name: 'All apps' }))
      expect(router.state.location.pathname).toBe('/apps')
      await router.navigate('/apps/4/settings')

      await user.type(await screen.findByLabelText('Name'), ' shop')
      await user.click(screen.getByRole('link', { name: 'All apps' }))
      const dialog = screen.getByRole('dialog', { name: 'Leave without saving?' })
      expect(dialog).toHaveTextContent('Name and address has changes')
      await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
      expect(router.state.location.pathname).toBe('/apps/4/settings')
      expect(screen.getByLabelText('Name')).toHaveValue('Shop shop')

      // The jump list moves within the page and is never blocked.
      await user.click(screen.getByRole('link', { name: 'Danger zone' }))
      expect(screen.queryByRole('dialog')).toBeNull()

      await user.click(screen.getByRole('link', { name: 'All apps' }))
      await user.click(screen.getByRole('button', { name: 'Leave page' }))
      expect(router.state.location.pathname).toBe('/apps')
    },
  )

  it('starts the repo dropdown on the likely repo, saved only with Save', async () => {
    REPOS = [
      { full_name: 'me/blog', default_branch: 'main', private: false },
      { full_name: 'me/shop-web', default_branch: 'trunk', private: true },
    ]
    const user = userEvent.setup()
    const router = show()
    const block = screen.getByRole('group', { name: 'GitHub repo' })
    expect(block).toHaveAttribute('id', 'github-repo') // the anchor other pages link to
    expect(within(block).getByLabelText('Repo')).toHaveAttribute('data-value', 'me/shop-web')
    expect(within(block).getByText(/Looks like this one/)).toBeInTheDocument()
    expect(update.mutate).not.toHaveBeenCalledWith(
      expect.objectContaining({ repo: expect.anything() }),
      expect.anything(),
    )
    // A suggestion isn't an unsaved edit: leaving doesn't ask.
    await user.click(screen.getByRole('link', { name: 'All apps' }))
    expect(router.state.location.pathname).toBe('/apps')
    await router.navigate('/apps/4/settings')
    const again = await screen.findByRole('group', { name: 'GitHub repo' })
    await user.click(within(again).getByRole('button', { name: 'Save' }))
    expect(update.mutate).toHaveBeenCalledWith(
      { repo: 'me/shop-web', repo_host: 'github', repo_branch: '' },
      expect.anything(),
    )
  })

  it('turns GitHub issues on for a private repo, with the lowest severity', async () => {
    REPOS = [{ full_name: 'me/shop', default_branch: 'main', private: true }]
    Object.assign(app, { repo: 'me/shop' })
    try {
      const user = userEvent.setup()
      show()
      const block = screen.getByRole('group', { name: 'GitHub issues' })
      expect(block).toHaveAttribute('id', 'github-issues')
      const box = within(block).getByRole('checkbox', {
        name: 'Open GitHub issues for new findings',
      })
      expect(box).not.toBeChecked() // off by default
      await user.click(box)
      await pickOption(user, within(block).getByLabelText('Lowest severity'), 'medium')
      await user.click(within(block).getByRole('button', { name: 'Save' }))
      expect(update.mutate.mock.calls.at(-1)![0]).toEqual({
        github_issues: true,
        github_issues_min_severity: 'medium',
      })
    } finally {
      Object.assign(app, { repo: null })
    }
  })

  it('picks Linear for the app, without needing a repo', async () => {
    const user = userEvent.setup()
    show()
    const block = screen.getByRole('group', { name: 'Issue tracker' })
    expect(within(block).queryByRole('button', { name: 'Save' })).toBeNull() // GitHub, unchanged
    await pickOption(user, within(block).getByLabelText('Send issues to'), 'linear')
    await user.click(
      within(block).getByRole('checkbox', { name: 'Open Linear issues for new findings' }),
    )
    await pickOption(user, within(block).getByLabelText('Lowest severity'), 'medium')
    await user.click(within(block).getByRole('button', { name: 'Save' }))
    expect(update.mutate.mock.calls.at(-1)![0]).toEqual({
      issue_tracker: 'linear',
      github_issues: true,
      github_issues_min_severity: 'medium',
    })
  })

  it('hides the GitHub block for an app on Jira, and moving back saves GitHub off', async () => {
    Object.assign(app, { issue_tracker: 'jira', github_issues: true })
    try {
      const user = userEvent.setup()
      show()
      expect(screen.queryByRole('group', { name: 'GitHub issues' })).toBeNull()
      const block = screen.getByRole('group', { name: 'Issue tracker' })
      expect(
        within(block).getByRole('checkbox', { name: 'Open Jira issues for new findings' }),
      ).toBeChecked()
      await pickOption(user, within(block).getByLabelText('Send issues to'), 'github')
      await user.click(within(block).getByRole('button', { name: 'Save' }))
      expect(update.mutate.mock.calls.at(-1)![0]).toEqual({
        issue_tracker: 'github',
        github_issues: false,
      })
    } finally {
      Object.assign(app, { issue_tracker: 'github', github_issues: false })
    }
  })

  it('keeps GitHub issues off for a public repo and points to security advisories', () => {
    REPOS = [{ full_name: 'me/shop', default_branch: 'main', private: false }]
    Object.assign(app, { repo: 'me/shop' })
    try {
      show()
      const block = screen.getByRole('group', { name: 'GitHub issues' })
      expect(within(block).queryByRole('checkbox')).toBeNull()
      expect(block).toHaveTextContent('me/shop is public')
      expect(within(block).getByRole('link', { name: /Security advisories/ })).toHaveAttribute(
        'href',
        'https://github.com/me/shop/security/advisories',
      )
    } finally {
      Object.assign(app, { repo: null })
    }
  })

  it('makes the browser ask before a reload while edits are unsaved', async () => {
    const user = userEvent.setup()
    show()
    const before = () => {
      const e = new Event('beforeunload', { cancelable: true })
      window.dispatchEvent(e)
      return e.defaultPrevented
    }
    expect(before()).toBe(false)
    const block = screen.getByRole('group', { name: 'DKIM selectors' })
    await user.type(within(block).getByLabelText('Selectors'), 'google')
    expect(before()).toBe(true)
  })
})
