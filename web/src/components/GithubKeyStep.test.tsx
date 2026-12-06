// Tests for the GitHub token step shown in place of a repo picker: with a token saved the picker
// shows; without one an admin gets the token field, the link to GitHub's token page and what to
// set there; Save and test saves through settings, runs the GitHub test and moves on; a refused
// token is removed again with its reason shown; a member sees who can add it.
// Uses: vitest, @testing-library/react, GithubKeyStep, AdminOnly (RoleContext). Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ApiError } from '@/api/client'
import { RoleContext } from '@/components/AdminOnly'
import { GithubGate } from '@/components/GithubKeyStep'

let githubSet = false
let verdict = { ok: true, message: 'Works. The token can read 3 repos.', checks: [] }
const save = vi.fn(async (body: Record<string, string>) => {
  githubSet = Boolean(body.github_token)
})
const test = vi.fn(async () => verdict)
vi.mock('@/api/hooks-alerts', () => ({
  useSettings: () => ({ isLoading: false, data: { secrets_set: { github_token: githubSet } } }),
  useSaveSettings: () => ({ mutateAsync: save }),
  useIntegrationTest: () => ({ mutateAsync: test }),
}))

function setup(admin = true) {
  render(
    <RoleContext.Provider value={admin}>
      <GithubGate footer={<button type="button">Back</button>}>
        <p>The repo list</p>
      </GithubGate>
    </RoleContext.Provider>,
  )
  return userEvent.setup()
}

beforeEach(() => {
  githubSet = false
  verdict = { ok: true, message: 'Works. The token can read 3 repos.', checks: [] }
  save.mockClear()
  test.mockClear()
})

describe('GithubGate', () => {
  it('shows what it guards when a token is saved', () => {
    githubSet = true
    setup()
    expect(screen.getByText('The repo list')).toBeInTheDocument()
    expect(screen.queryByLabelText('Token')).toBeNull()
  })

  it('asks an admin for the token, with the link and the read-only settings', () => {
    setup()
    expect(screen.queryByText('The repo list')).toBeNull()
    expect(screen.getByLabelText('Token')).toHaveAttribute('type', 'password')
    expect(screen.getByRole('link', { name: /Create a token/ })).toHaveAttribute(
      'href',
      'https://github.com/settings/personal-access-tokens/new',
    )
    const list = screen.getByLabelText('Set on GitHub')
    expect(list).toHaveTextContent('ContentsRead-only')
    expect(list).toHaveTextContent('Repository accessOnly select repositories')
    expect(screen.getByRole('button', { name: 'Save and test' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Back' })).toBeInTheDocument()
  })

  it('saves, tests and moves on without showing the token', async () => {
    const user = setup()
    await user.type(screen.getByLabelText('Token'), ' github_pat_abc ')
    await user.click(screen.getByRole('button', { name: 'Save and test' }))
    expect(save).toHaveBeenCalledWith({ github_token: 'github_pat_abc' })
    expect(test).toHaveBeenCalledWith('github')
    expect(await screen.findByText('The repo list')).toBeInTheDocument()
    expect(document.body).not.toHaveTextContent('github_pat_abc')
  })

  it('removes a refused token and says why', async () => {
    verdict = { ok: false, message: 'GitHub rejected the token (401).', checks: [] }
    const user = setup()
    await user.type(screen.getByLabelText('Token'), 'github_pat_bad')
    await user.click(screen.getByRole('button', { name: 'Save and test' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('GitHub rejected the token (401).')
    expect(save).toHaveBeenLastCalledWith({ github_token: '' })
    expect(screen.queryByText('The repo list')).toBeNull()
    // What was pasted stays in the field, so it can be tried again.
    expect(screen.getByLabelText('Token')).toHaveValue('github_pat_bad')
  })

  it('shows the server’s words when the save itself is refused', async () => {
    save.mockRejectedValueOnce(new ApiError(400, 'That’s your SecFlash login password, not a key.'))
    const user = setup()
    await user.type(screen.getByLabelText('Token'), 'hunter2')
    await user.click(screen.getByRole('button', { name: 'Save and test' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('login password')
    expect(test).not.toHaveBeenCalled()
  })

  it('tells a member that an admin has to add the token', () => {
    setup(false)
    expect(screen.getByText(/An admin has to add the token/)).toBeInTheDocument()
    expect(screen.queryByLabelText('Token')).toBeNull()
    expect(screen.queryByText('The repo list')).toBeNull()
  })
})
