// Tests for the follow-up card in Settings → Notifications: "When nobody reacts" saves the hours
// and the second channel, with Off for the hours, and has no reminder or test alert field (those
// are on the Alerts page), and a save never writes the Alerts page switches back.
// Uses: vitest, @testing-library/react, FollowUpCards. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { AlertChain } from '@/api/hooks-alert-chain'
import { pickOption } from '@/test/select'
import { FollowUpCards } from './FollowUpCards'

const save = vi.fn()
let chain: AlertChain

vi.mock('@/api/hooks-alert-chain', async (real) => ({
  ...(await real<typeof import('@/api/hooks-alert-chain')>()),
  useAlertChain: () => ({ isLoading: false, data: chain }),
  useSaveAlertChain: () => ({ mutate: save, isPending: false }),
}))

beforeEach(() => {
  save.mockReset()
  chain = {
    test: {
      enabled: true,
      days: 30,
      day_choices: [7, 14, 30, 90],
      channels: ['ntfy'],
      next_at: '2026-12-10T08:00:00Z',
      last: null,
    },
    follow_up: {
      repeat_hours: 4,
      repeat_channel: null,
      reminder_days: 5,
      repeat_choices: [1, 4, 12, 24],
      repeat_max: 3,
      reminder_choices: [3, 5, 7, 14],
      reminder_max: 4,
      last_repeat_at: null,
      last_reminder_at: null,
    },
  }
})

const SAVED = {
  test_enabled: true,
  test_days: 30,
  repeat_hours: 4,
  repeat_channel: null,
  reminder_days: 5,
}

describe('FollowUpCard', () => {
  it('shows the saved hours with Off as a choice, and no reminder field', async () => {
    const user = userEvent.setup()
    render(<FollowUpCards connected={['ntfy', 'slack']} />)
    const card = within(screen.getByTestId('follow-up-card'))
    expect(card.getByLabelText(/critical alert again/)).toHaveAttribute('data-value', '4')
    expect(card.queryByText(/remind/i)).not.toBeInTheDocument()
    expect(screen.queryByText(/test alert/i)).not.toBeInTheDocument()
    expect(card.getByLabelText('Second channel for repeats')).toHaveAttribute('data-value', '')
    expect(card.getByRole('button', { name: 'Save' })).toBeDisabled()
    await user.click(card.getByLabelText(/critical alert again/))
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual([
      'Off',
      'After 1 hour',
      'After 4 hours',
      'After 12 hours',
      'After 24 hours',
    ])
  })

  it('saves the hours and the second channel, keeping the saved reminder days', async () => {
    const user = userEvent.setup()
    render(<FollowUpCards connected={['ntfy', 'slack']} />)
    const card = within(screen.getByTestId('follow-up-card'))
    await pickOption(user, card.getByLabelText(/critical alert again/), '12')
    await pickOption(user, card.getByLabelText('Second channel for repeats'), 'Slack')
    await user.click(card.getByRole('button', { name: 'Save' }))
    expect(save.mock.calls[0][0]).toEqual({
      ...SAVED,
      repeat_hours: 12,
      repeat_channel: 'slack',
    })
  })

  it('offers only connected channels, plus a saved one that was disconnected', async () => {
    const user = userEvent.setup()
    chain.follow_up.repeat_channel = 'telegram'
    render(<FollowUpCards connected={['ntfy']} />)
    const field = screen.getByLabelText('Second channel for repeats')
    expect(field).toHaveAttribute('data-value', 'telegram')
    await user.click(field)
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual([
      'None',
      'ntfy',
      'Telegram',
    ])
  })

  it('locks the second channel while repeats are off', async () => {
    const user = userEvent.setup()
    render(<FollowUpCards connected={['ntfy']} />)
    await pickOption(user, screen.getByLabelText(/critical alert again/), 'Off')
    expect(screen.getByLabelText('Second channel for repeats')).toBeDisabled()
  })
})
