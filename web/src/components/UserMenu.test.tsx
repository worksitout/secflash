// Tests for the account menu: Integrations, Settings (opens /settings), then Log out; Docs moved to
// the main sidebar's Resources group.
// Uses: vitest, @testing-library/react, react-router, UserMenu. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router'
import { UserMenu } from './UserMenu'

vi.mock('@/api/hooks', () => ({ useMe: () => ({ data: { email: 'a@b.test' } }) }))
vi.mock('@/lib/integrationsLink', () => ({ useIntegrationsModal: () => ({ openGrid: vi.fn() }) }))

function setup() {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <Routes>
          <Route path="/" element={<UserMenu />} />
          <Route path="/settings" element={<p>The settings page</p>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('account menu', () => {
  it('has Integrations, Settings and Log out, and no Docs', async () => {
    setup()
    await userEvent.click(screen.getByRole('button', { name: /a@b\.test/ }))
    const names = screen.getAllByRole('menuitem').map((el) => el.textContent?.trim())
    expect(names).toEqual(['Integrations', 'Settings', 'Log out'])
    await userEvent.click(screen.getByRole('menuitem', { name: 'Settings' }))
    expect(screen.getByText('The settings page')).toBeInTheDocument()
  })
})
