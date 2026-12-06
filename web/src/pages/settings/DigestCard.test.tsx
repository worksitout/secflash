// Tests for the weekly digest in Settings: the admin card shows the saved schedule, when the next
// one goes out and which channels aren't connected, saves the day, hour, time zone and channels,
// refuses "on" with no channel, and sends a test only from saved settings; the Account card opts
// you in or out and says plainly when the digest email is off or can't be sent.
// Uses: vitest, @testing-library/react, DigestCard, DigestOptInCard. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { DigestSettings, MyDigest } from '@/api/hooks-digest'
import { DigestCard, digestProblem } from './DigestCard'
import { DigestOptInCard } from './DigestOptInCard'
import { pickOption } from '@/test/select'

const save = vi.fn()
const test = vi.fn()
const saveMine = vi.fn()
let digest: DigestSettings
let mine: MyDigest

vi.mock('@/api/hooks-digest', () => ({
  useDigest: () => ({ isLoading: false, data: digest }),
  useSaveDigest: () => ({ mutate: save, isPending: false }),
  useSendTestDigest: () => ({ mutate: test, isPending: false }),
  useMyDigest: () => ({ data: mine }),
  useSaveMyDigest: () => ({ mutate: saveMine, isPending: false }),
}))

beforeEach(() => {
  save.mockReset()
  test.mockReset()
  saveMine.mockReset()
  digest = {
    enabled: true,
    day: 0,
    hour: 8,
    tz: null,
    channels: ['email'],
    time_zone: 'UTC',
    next_at: '2026-11-02T08:00:00Z',
    last_sent_at: null,
    opted_in: 2,
    ready: { email: true, ntfy: true, telegram: false, webhook: false },
  }
  mine = {
    opted_in: false,
    email_on: true,
    schedule: 'on, Monday at 08:00 (UTC), to email',
    email: 'me@example.com',
    mail_ready: true,
  }
})

describe('DigestCard', () => {
  it('shows the schedule, opted-in count and unconnected channels', () => {
    render(<DigestCard />)
    expect(screen.getByLabelText('Send a weekly digest')).toBeChecked()
    expect(screen.getByLabelText('Day')).toHaveAttribute('data-value', '0')
    expect(screen.getByLabelText('Hour')).toHaveAttribute('data-value', '8')
    expect(screen.getByText(/2 so far/)).toBeInTheDocument()
    expect(screen.getByLabelText(/Telegram/)).not.toBeChecked()
    expect(screen.getAllByText('(not connected)')).toHaveLength(7)
    expect(screen.getByTestId('digest-when')).toHaveTextContent('Next digest:')
    expect(screen.getByTestId('digest-when')).toHaveTextContent('None sent yet.')
    expect(screen.getByRole('button', { name: 'Save digest' })).toBeDisabled() // nothing changed
  })

  it('saves the day, hour, time zone and channels', async () => {
    const user = userEvent.setup()
    render(<DigestCard />)
    await pickOption(user, screen.getByLabelText('Day'), 'Friday')
    await pickOption(user, screen.getByLabelText('Hour'), '17:00')
    await pickOption(user, screen.getByLabelText('Time zone'), 'Server time zone (UTC)')
    await user.click(screen.getByLabelText(/ntfy/))
    await user.click(screen.getByRole('button', { name: 'Save digest' }))
    expect(save).toHaveBeenCalledWith(
      { enabled: true, day: 4, hour: 17, tz: null, channels: ['email', 'ntfy'] },
      expect.anything(),
    )
  })

  it('refuses on with no channel', async () => {
    const user = userEvent.setup()
    render(<DigestCard />)
    await user.click(screen.getByLabelText(/Email to each person/))
    expect(screen.getByRole('alert')).toHaveTextContent('Pick at least one channel')
    expect(screen.getByRole('button', { name: 'Save digest' })).toBeDisabled()
    expect(digestProblem({ enabled: false, day: 0, hour: 8, channels: [] })).toBeNull()
  })

  it('sends a test only from saved settings', async () => {
    const user = userEvent.setup()
    render(<DigestCard />)
    const button = screen.getByRole('button', { name: /Send a test digest now/ })
    await user.click(button)
    expect(test).toHaveBeenCalledTimes(1)
    await user.click(screen.getByLabelText(/ntfy/))
    expect(button).toBeDisabled() // unsaved changes: save first
  })

  it('says when the digest is off', () => {
    digest = { ...digest, enabled: false, next_at: null, last_sent_at: '2026-10-26T08:00:00Z' }
    render(<DigestCard />)
    expect(screen.getByTestId('digest-when')).toHaveTextContent('The digest is off.')
    expect(screen.getByTestId('digest-when')).toHaveTextContent('Last sent')
  })
})

describe('DigestOptInCard', () => {
  it('opts in and out', async () => {
    const user = userEvent.setup()
    const { rerender } = render(<DigestOptInCard />)
    expect(screen.getByText(/It goes to me@example.com/)).toBeInTheDocument()
    await user.click(screen.getByLabelText(/Email me a summary/))
    expect(saveMine).toHaveBeenLastCalledWith(true, expect.anything())
    mine = { ...mine, opted_in: true }
    rerender(<DigestOptInCard />)
    await user.click(screen.getByLabelText(/Email me a summary/))
    expect(saveMine).toHaveBeenLastCalledWith(false, expect.anything())
  })

  it('says plainly when the email is off or there is no mail server', () => {
    mine = { ...mine, email_on: false }
    const { rerender } = render(<DigestOptInCard />)
    expect(screen.getByText(/hasn’t turned on the digest email/)).toBeInTheDocument()
    mine = { ...mine, email_on: true, mail_ready: false }
    rerender(<DigestOptInCard />)
    expect(screen.getByText(/No mail server is set up/)).toBeInTheDocument()
  })
})
