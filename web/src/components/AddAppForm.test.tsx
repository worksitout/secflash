// Tests for the Add app forms: the site's name defaults to the address's host (shown as the
// placeholder), a typed name and the picked project are sent with the address; the repo-only form
// sends the repo (no address) picked from the searchable list or typed as owner/name, its name
// defaults to the repo's name, and with no GitHub token it starts with the token step in place,
// then goes on to the repo list; the site-and-repo form sends both in one request. An address held
// by an app in Trash gets the server's words and, for an admin, a Restore button that restores it.
// Uses: vitest, @testing-library/react, AddAppForm, lib/project. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { ApiError } from '@/api/client'
import { RoleContext } from '@/components/AdminOnly'
import { AddAppForm, hostOf, RepoOnlyForm, repoNameOf, SiteRepoForm } from '@/components/AddAppForm'
import { ProjectProvider } from '@/lib/project'
import { pickOption } from '@/test/select'

const mutate = vi.fn()
let githubSet = true
let repoList: { data?: { full_name: string }[]; isLoading: boolean; error?: unknown } = {
  data: [{ full_name: 'owner/postboard' }],
  isLoading: false,
}
vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => ({
    data: [
      { id: 1, name: 'My apps', app_count: 2, created_at: '' },
      { id: 2, name: 'Greenleaf', app_count: 3, created_at: '' },
    ],
  }),
  useGithubRepos: () => repoList,
}))
vi.mock('@/api/hooks-repos', () => ({ useRepos: () => repoList }))
const saveSettings = vi.fn(async (body: Record<string, string>) => {
  githubSet = Boolean(body.github_token)
})
vi.mock('@/api/hooks-alerts', () => ({
  useSettings: () => ({ isLoading: false, data: { secrets_set: { github_token: githubSet } } }),
  useSaveSettings: () => ({ mutateAsync: saveSettings }),
  useIntegrationTest: () => ({
    mutateAsync: async () => ({ ok: true, message: 'Works.', checks: [] }),
  }),
}))
const restore = vi.fn()
vi.mock('@/api/hooks-trash', () => ({
  useRestoreFromTrash: () => ({ mutate: restore, isPending: false }),
}))
vi.mock('@/api/hooks', () => ({ useAddApp: () => ({ mutate, isPending: false }) }))

function setup(ui: React.ReactNode = <AddAppForm />) {
  return render(
    <MemoryRouter>
      <ProjectProvider>{ui}</ProjectProvider>
    </MemoryRouter>,
  )
}

beforeEach(() => {
  localStorage.clear()
  mutate.mockReset()
  githubSet = true
  repoList = { data: [{ full_name: 'owner/postboard' }], isLoading: false }
})

describe('AddAppForm', () => {
  it('reads the host from what was typed', () => {
    expect(hostOf('https://shop.example.com/path')).toBe('shop.example.com')
    expect(hostOf('example.com')).toBe('example.com')
    expect(hostOf('')).toBe('')
  })

  it('shows the host as the default name and sends an empty name for it', async () => {
    const user = userEvent.setup()
    setup()
    await user.type(screen.getByRole('textbox', { name: 'Address' }), 'https://example.com')
    expect(screen.getByRole('textbox', { name: 'Name' })).toHaveAttribute(
      'placeholder',
      'example.com',
    )
    await user.click(screen.getByRole('button', { name: /Add app/ }))
    expect(mutate).toHaveBeenCalledWith(
      { url: 'https://example.com', name: '', projectId: 1 },
      expect.anything(),
    )
  })

  it('sends the typed name and the picked project', async () => {
    const user = userEvent.setup()
    setup()
    await user.type(screen.getByRole('textbox', { name: 'Address' }), 'https://example.com')
    await user.type(screen.getByRole('textbox', { name: 'Name' }), ' Shop ')
    await pickOption(user, screen.getByRole('combobox', { name: 'Project' }), '2')
    await user.click(screen.getByRole('button', { name: /Add app/ }))
    expect(mutate).toHaveBeenCalledWith(
      { url: 'https://example.com', name: 'Shop', projectId: 2 },
      expect.anything(),
    )
  })
})

describe('RepoOnlyForm', () => {
  it('reads the repo name from what was typed', () => {
    expect(repoNameOf('owner/postboard')).toBe('postboard')
    expect(repoNameOf('https://github.com/owner/postboard.git')).toBe('postboard')
    expect(repoNameOf('postboard')).toBe('')
  })

  it('sends the repo and no address, the repo name as the default name', async () => {
    const user = userEvent.setup()
    setup(<RepoOnlyForm />)
    expect(screen.queryByLabelText('Token')).toBeNull()
    await pickOption(user, screen.getByRole('combobox', { name: 'Repo' }), 'owner/postboard')
    expect(screen.getByRole('textbox', { name: 'Name' })).toHaveAttribute(
      'placeholder',
      'postboard',
    )
    await user.click(screen.getByRole('button', { name: /Add app/ }))
    expect(mutate).toHaveBeenCalledWith(
      { repo: 'owner/postboard', repoHost: 'github', name: '', projectId: 1 },
      expect.anything(),
    )
  })

  it('takes a repo typed as owner/name that the list doesn’t hold', async () => {
    const user = userEvent.setup()
    setup(<RepoOnlyForm />)
    await user.click(screen.getByRole('combobox', { name: 'Repo' }))
    await user.type(screen.getByRole('searchbox'), 'other/site')
    await user.click(screen.getByRole('option', { name: 'Use “other/site”' }))
    await user.click(screen.getByRole('button', { name: /Add app/ }))
    expect(mutate).toHaveBeenCalledWith(
      { repo: 'other/site', repoHost: 'github', name: '', projectId: 1 },
      expect.anything(),
    )
  })

  it('asks for a repo before adding', async () => {
    setup(<RepoOnlyForm />)
    await userEvent.click(screen.getByRole('button', { name: /Add app/ }))
    expect(screen.getByRole('alert')).toHaveTextContent('Pick a repo first.')
    expect(mutate).not.toHaveBeenCalled()
  })

  it('with no token: the token step first, in place, then the repo list', async () => {
    githubSet = false
    const user = userEvent.setup()
    setup(<RepoOnlyForm footer={<button type="button">Back</button>} />)
    expect(screen.queryByRole('combobox', { name: 'Repo' })).toBeNull()
    expect(screen.queryByRole('link', { name: /Integrations/ })).toBeNull()
    expect(screen.getByRole('button', { name: 'Back' })).toBeInTheDocument()
    await user.type(screen.getByLabelText('Token'), 'github_pat_abc')
    await user.click(screen.getByRole('button', { name: 'Save and test' }))
    expect(saveSettings).toHaveBeenCalledWith({ github_token: 'github_pat_abc' })
    expect(await screen.findByRole('combobox', { name: 'Repo' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Back' })).toBeInTheDocument()
  })
})

describe('SiteRepoForm', () => {
  it('sends the address and the repo together, the host as the default name', async () => {
    const user = userEvent.setup()
    setup(<SiteRepoForm />)
    await user.type(screen.getByRole('textbox', { name: 'Address' }), 'https://example.com')
    await pickOption(user, screen.getByRole('combobox', { name: 'Repo' }), 'owner/postboard')
    expect(screen.getByRole('textbox', { name: 'Name' })).toHaveAttribute(
      'placeholder',
      'example.com',
    )
    await pickOption(user, screen.getByRole('combobox', { name: 'Project' }), '2')
    await user.click(screen.getByRole('button', { name: /Add app/ }))
    expect(mutate).toHaveBeenCalledWith(
      {
        url: 'https://example.com',
        repo: 'owner/postboard',
        repoHost: 'github',
        name: '',
        projectId: 2,
      },
      expect.anything(),
    )
  })

  it('asks for a repo before adding, and shows the server’s refusal', async () => {
    const user = userEvent.setup()
    setup(<SiteRepoForm />)
    await user.type(screen.getByRole('textbox', { name: 'Address' }), 'https://example.com')
    await user.click(screen.getByRole('button', { name: /Add app/ }))
    expect(screen.getByRole('alert')).toHaveTextContent('Pick a repo first.')
    expect(mutate).not.toHaveBeenCalled()
    mutate.mockImplementation((_vars, opts) =>
      opts.onError(new ApiError(422, 'the token can’t read this repo', {})),
    )
    await pickOption(user, screen.getByRole('combobox', { name: 'Repo' }), 'owner/postboard')
    await user.click(screen.getByRole('button', { name: /Add app/ }))
    expect(screen.getByRole('alert')).toHaveTextContent('the token can’t read this repo')
  })

  it('with no token: the token step first, in place, then the address and the repo', async () => {
    githubSet = false
    const user = userEvent.setup()
    setup(<SiteRepoForm />)
    expect(screen.queryByRole('textbox', { name: 'Address' })).toBeNull()
    await user.type(screen.getByLabelText('Token'), 'github_pat_abc')
    await user.click(screen.getByRole('button', { name: 'Save and test' }))
    expect(await screen.findByRole('textbox', { name: 'Address' })).toBeInTheDocument()
    expect(screen.getByRole('combobox', { name: 'Repo' })).toBeInTheDocument()
  })
})

describe('the repo dropdown with nothing to pick', () => {
  it('says no repos were found, links to the GitHub card and closes the pop-up on the way', async () => {
    repoList = { data: [], isLoading: false }
    const done = vi.fn()
    const user = userEvent.setup()
    setup(<SiteRepoForm onDone={done} />)
    expect(screen.getByText(/No repos found\. Add some/)).toBeInTheDocument()
    const link = screen.getByRole('link', { name: 'here' })
    expect(link).toHaveAttribute('href', '/?integrations=github')
    expect(link).toHaveClass('underline')
    await user.click(link)
    expect(done).toHaveBeenCalled()
  })

  it('still takes a repo typed as owner/name', async () => {
    repoList = { data: [], isLoading: false }
    const user = userEvent.setup()
    setup(<RepoOnlyForm />)
    expect(screen.getByRole('link', { name: 'here' })).toBeInTheDocument()
    await user.click(screen.getByRole('combobox', { name: 'Repo' }))
    await user.type(screen.getByRole('searchbox'), 'other/site')
    await user.click(screen.getByRole('option', { name: 'Use “other/site”' }))
    await user.click(screen.getByRole('button', { name: /Add app/ }))
    expect(mutate).toHaveBeenCalledWith(
      { repo: 'other/site', repoHost: 'github', name: '', projectId: 1 },
      expect.anything(),
    )
  })

  it('says nothing of the kind while loading or when there are repos', () => {
    repoList = { data: undefined, isLoading: true }
    const { unmount } = setup(<RepoOnlyForm />)
    expect(screen.queryByText(/No repos found/)).toBeNull()
    unmount()
    repoList = { data: [{ full_name: 'owner/postboard' }], isLoading: false }
    setup(<RepoOnlyForm />)
    expect(screen.queryByText(/No repos found/)).toBeNull()
  })

  it('shows the server’s reason when the list couldn’t be loaded', () => {
    repoList = {
      data: undefined,
      isLoading: false,
      error: new ApiError(502, 'GitHub refused the token', { detail: 'GitHub refused the token' }),
    }
    setup(<RepoOnlyForm />)
    expect(screen.getByRole('alert')).toHaveTextContent('GitHub refused the token')
    expect(screen.queryByText(/No repos found/)).toBeNull()
  })
})

describe('an address in Trash', () => {
  const inTrash = new ApiError(409, 'This app is in Trash. An admin can restore it.', {
    detail: 'This app is in Trash. An admin can restore it.',
    trashed_app_id: 5,
  })

  async function tryAdding(admin: boolean) {
    mutate.mockImplementation((_vars, opts) => opts.onError(inTrash))
    setup(
      <RoleContext.Provider value={admin}>
        <AddAppForm />
      </RoleContext.Provider>,
    )
    await userEvent.type(screen.getByRole('textbox', { name: 'Address' }), 'https://shop.example')
    await userEvent.click(screen.getByRole('button', { name: /Add app/ }))
  }

  it('says so and lets an admin restore it', async () => {
    await tryAdding(true)
    expect(screen.getByRole('alert')).toHaveTextContent('This app is in Trash.')
    await userEvent.click(screen.getByRole('button', { name: 'Restore it' }))
    expect(restore.mock.calls[0][0]).toEqual({ kind: 'app', id: 5 })
  })

  it('offers a member no Restore', async () => {
    await tryAdding(false)
    expect(screen.getByRole('alert')).toHaveTextContent('This app is in Trash.')
    expect(screen.queryByRole('button', { name: 'Restore it' })).toBeNull()
  })
})
