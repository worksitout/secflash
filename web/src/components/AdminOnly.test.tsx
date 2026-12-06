// Tests for roles in the dashboard: AdminFieldset locks a block for a member (fields disabled,
// "Admins only" shown) and leaves it alone for an admin; Settings → Users sends the role picked for
// an invite and changes a user's role, and a member sees only the hint.
// Uses: vitest, @testing-library/react, AdminOnly, UsersTab. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { UsersTab } from '@/pages/settings/UsersTab'
import { AdminFieldset, RoleContext } from './AdminOnly'
import { pickOption } from '@/test/select'

let me: { id: number; email: string; is_admin: boolean } = {
  id: 1,
  email: 'a@example.com',
  is_admin: true,
}
const post = vi.fn()
const patch = vi.fn()
vi.mock('@/api/client', async () => {
  const real = await vi.importActual<typeof import('@/api/client')>('@/api/client')
  return {
    ...real,
    api: {
      POST: (...a: unknown[]) => post(...a),
      PATCH: (...a: unknown[]) => patch(...a),
    },
  }
})
vi.mock('@/api/hooks', () => ({
  useMe: () => ({ data: me }),
  useUsers: () => ({
    data: [
      { id: 1, email: 'a@example.com', is_admin: true, created_at: '2026-10-01T10:00:00Z' },
      { id: 2, email: 'm@example.com', is_admin: false, created_at: '2026-10-02T10:00:00Z' },
    ],
    isLoading: false,
  }),
}))

const ok = (data: unknown) => ({ data, response: new Response(null, { status: 200 }) })

function wrap(ui: React.ReactNode) {
  const qc = new QueryClient()
  return render(
    <QueryClientProvider client={qc}>
      <RoleContext.Provider value={me.is_admin}>{ui}</RoleContext.Provider>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  post.mockReset()
  patch.mockReset()
  me = { id: 1, email: 'a@example.com', is_admin: true }
})

describe('AdminFieldset', () => {
  it('locks the block for a member', () => {
    render(
      <RoleContext.Provider value={false}>
        <AdminFieldset>
          <input aria-label="Schedule" />
        </AdminFieldset>
      </RoleContext.Provider>,
    )
    expect(screen.getByLabelText('Schedule')).toBeDisabled()
    expect(screen.getByText('Admins only')).toBeInTheDocument()
  })

  it('leaves it alone for an admin', () => {
    render(
      <AdminFieldset>
        <input aria-label="Schedule" />
      </AdminFieldset>,
    )
    expect(screen.getByLabelText('Schedule')).toBeEnabled()
    expect(screen.queryByText('Admins only')).not.toBeInTheDocument()
  })
})

describe('UsersTab roles', () => {
  it('invites with the picked role', async () => {
    const user = userEvent.setup()
    post.mockResolvedValue(ok({ link: 'https://x/invite/abc', expires_at: '2026-10-24T10:00:00Z' }))
    wrap(<UsersTab />)
    await pickOption(user, screen.getByLabelText('Role'), 'admin')
    await user.click(screen.getByRole('button', { name: /Create invite link/ }))
    expect(post).toHaveBeenCalledWith('/api/auth/invites', { body: { is_admin: true } })
    expect(await screen.findByText('https://x/invite/abc')).toBeInTheDocument()
  })

  it('makes a member an admin', async () => {
    const user = userEvent.setup()
    patch.mockResolvedValue(ok({ id: 2, email: 'm@example.com', is_admin: true }))
    wrap(<UsersTab />)
    await pickOption(user, screen.getByLabelText('Role of m@example.com'), 'admin')
    expect(patch).toHaveBeenCalledWith('/api/auth/users/{user_id}', {
      params: { path: { user_id: 2 } },
      body: { is_admin: true },
    })
  })

  it('shows a member only the hint', () => {
    me = { ...me, is_admin: false }
    wrap(<UsersTab />)
    expect(screen.getByText(/Admins only/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Create invite link/ })).not.toBeInTheDocument()
  })
})
