// Tests for RepoScopeCard: seeds from the app, saves both lists, and Reset brings back the
// default excludes.
// Uses: vitest, @testing-library/react. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { App } from '@/api/types'
import { DEFAULT_REPO_EXCLUDE, RepoScopeCard } from './RepoScopeCard'

const update = { mutate: vi.fn(), isPending: false }
vi.mock('@/api/hooks', () => ({
  useUpdateApp: () => update,
}))

const app = {
  id: 1,
  repo: 'me/shop',
  repo_include: '',
  repo_exclude: 'dist',
} as unknown as App

describe('RepoScopeCard', () => {
  it('resets the excludes to the defaults and saves', async () => {
    const user = userEvent.setup()
    render(<RepoScopeCard app={app} />)
    expect(screen.getByLabelText('Exclude')).toHaveValue('dist')
    await user.click(screen.getByRole('button', { name: 'Reset excludes' }))
    expect(screen.getByLabelText('Exclude')).toHaveValue(DEFAULT_REPO_EXCLUDE)
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(update.mutate).toHaveBeenCalledWith(
      { repo_include: '', repo_exclude: DEFAULT_REPO_EXCLUDE },
      expect.anything(),
    )
  })
})
