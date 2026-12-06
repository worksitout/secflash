// Tests for ScopeCard: seeds the textareas from the app and saves both lists.
// Uses: vitest, @testing-library/react. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { App } from '@/api/types'
import { ScopeCard } from './ScopeCard'

const update = { mutate: vi.fn(), isPending: false }
vi.mock('@/api/hooks', () => ({
  useUpdateApp: () => update,
}))

const app = {
  id: 1,
  scope_include: '/shop/*',
  scope_exclude: '',
} as unknown as App

describe('ScopeCard', () => {
  it('seeds the include box and saves both lists once changed', async () => {
    const user = userEvent.setup()
    render(<ScopeCard app={app} />)
    expect(screen.getByLabelText('Include')).toHaveValue('/shop/*')
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
    await user.type(screen.getByLabelText('Exclude'), '/logout')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(update.mutate).toHaveBeenCalledWith(
      { scope_include: '/shop/*', scope_exclude: '/logout' },
      expect.anything(),
    )
  })
})
