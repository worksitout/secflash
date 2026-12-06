// Tests for the sessions list and pending invites: your sessions show browser, system and address
// with this one marked and without its own Log out, and Log out other sessions asks first; a
// pending invite shows its role, maker and expiry, Resend shows the new link, Revoke asks first.
// Uses: vitest, @testing-library/react, SessionsCard, PendingInvites. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { PendingInvites } from './PendingInvites'
import { SessionsCard } from './SessionsCard'

const endOne = vi.fn()
const endOthers = vi.fn()
const resend = vi.fn()
const revoke = vi.fn()
const mutation = (mutate: unknown) => ({ mutate, isPending: false })

vi.mock('@/api/hooks-account', () => ({
  useMySessions: () => ({
    isLoading: false,
    data: [
      {
        id: 1,
        browser: 'Firefox',
        os: 'Windows',
        ip: '10.0.0.1',
        created_at: '2026-10-17T08:00:00Z',
        last_seen_at: '2026-10-17T09:00:00Z',
        expires_at: '2026-11-17T08:00:00Z',
        current: true,
      },
      {
        id: 2,
        browser: 'Safari',
        os: 'iOS',
        ip: '10.0.0.2',
        created_at: '2026-10-10T08:00:00Z',
        last_seen_at: '2026-10-16T09:00:00Z',
        expires_at: '2026-11-10T08:00:00Z',
        current: false,
      },
    ],
  }),
  useEndSession: () => mutation(endOne),
  useEndOtherSessions: () => mutation(endOthers),
  useInvites: () => ({
    isLoading: false,
    data: [
      {
        id: 5,
        is_admin: true,
        created_at: '2026-10-15T08:00:00Z',
        expires_at: '2026-10-16T08:00:00Z',
        expired: true,
        created_by_email: 'boss@example.com',
      },
    ],
  }),
  useResendInvite: () => mutation(resend),
  useRevokeInvite: () => mutation(revoke),
}))

beforeEach(() => vi.clearAllMocks())

describe('SessionsCard', () => {
  it('marks this session and logs out another', async () => {
    const user = userEvent.setup()
    render(<SessionsCard />)
    expect(screen.getByText('(this one)')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Log out Firefox on Windows' })).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Log out Safari on iOS' }))
    expect(endOne.mock.calls[0][0]).toBe(2)
    await user.click(screen.getByRole('button', { name: /Log out other sessions/ }))
    expect(endOthers).not.toHaveBeenCalled() // asks first
    await user.click(screen.getByRole('button', { name: 'Log out others' }))
    expect(endOthers).toHaveBeenCalled()
  })
})

describe('PendingInvites', () => {
  it('resends for a new link and asks before revoking', async () => {
    const user = userEvent.setup()
    resend.mockImplementation((_id: number, o: { onSuccess: (r: unknown) => void }) =>
      o.onSuccess({ link: 'https://x/invite/new', expires_at: '2026-10-24T08:00:00Z' }),
    )
    render(<PendingInvites />)
    expect(screen.getByText(/Admin invite/)).toBeInTheDocument()
    expect(screen.getByText(/by boss@example.com/)).toBeInTheDocument()
    expect(screen.getByText(/expired/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /Resend/ }))
    expect(await screen.findByText('https://x/invite/new')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /Revoke the admin invite/ }))
    expect(revoke).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'Revoke invite' }))
    expect(revoke.mock.calls[0][0]).toBe(5)
  })
})
