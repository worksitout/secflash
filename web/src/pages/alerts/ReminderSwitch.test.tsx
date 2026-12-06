// Tests for the reminder switch at the top of the Alerts page: off shows no picker; switching it on
// saves 7 days with the other follow-ups as saved; while on, the picker offers every 3, 5, 7 or 14
// days and saves the pick; switching it off saves 0.
// Uses: vitest, @testing-library/react, ReminderSwitch. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { AlertChain } from '@/api/hooks-alert-chain'
import { optionTexts } from '@/test/select'
import { ReminderSwitch } from './ReminderSwitch'

const save = vi.fn()
let chain: AlertChain

vi.mock('@/api/hooks-alert-chain', async (real) => ({
  ...(await real<typeof import('@/api/hooks-alert-chain')>()),
  useAlertChain: () => ({ isLoading: false, data: chain }),
  useSaveAlertChain: () => ({ mutate: save, isPending: false }),
}))

const SAVED = {
  test_enabled: true,
  test_days: 30,
  repeat_hours: 4,
  repeat_channel: 'slack',
}

beforeEach(() => {
  save.mockReset()
  chain = {
    test: {
      enabled: true,
      days: 30,
      day_choices: [7, 14, 30, 90],
      channels: ['ntfy'],
      next_at: null,
      last: null,
    },
    follow_up: {
      repeat_hours: 4,
      repeat_channel: 'slack',
      reminder_days: 0,
      repeat_choices: [1, 4, 12, 24],
      repeat_max: 3,
      reminder_choices: [3, 5, 7, 14],
      reminder_max: 4,
      last_repeat_at: null,
      last_reminder_at: null,
    },
  }
})

const box = () => screen.getByLabelText("Remind me about critical issues I haven't fixed")

describe('ReminderSwitch', () => {
  it('is off with no picker when nothing is saved', () => {
    render(<ReminderSwitch />)
    expect(box()).not.toBeChecked()
    expect(screen.queryByLabelText('How often')).not.toBeInTheDocument()
  })

  it('saves every 7 days when switched on, with the other follow-ups as saved', async () => {
    render(<ReminderSwitch />)
    await userEvent.click(box())
    expect(save.mock.calls[0][0]).toEqual({ ...SAVED, reminder_days: 7 })
  })

  it('offers every 3, 5, 7 or 14 days while on and saves the pick', async () => {
    const user = userEvent.setup()
    chain.follow_up.reminder_days = 7
    render(<ReminderSwitch />)
    expect(box()).toBeChecked()
    const picker = screen.getByLabelText('How often')
    expect(picker).toHaveAttribute('data-value', '7')
    expect(await optionTexts(user, picker)).toEqual([
      'Every 3 days',
      'Every 5 days',
      'Every 7 days',
      'Every 14 days',
    ])
    await user.click(screen.getByRole('option', { name: 'Every 14 days' }))
    expect(save.mock.calls.at(-1)?.[0]).toEqual({ ...SAVED, reminder_days: 14 })
  })

  it('saves 0 when switched off', async () => {
    chain.follow_up.reminder_days = 5
    render(<ReminderSwitch />)
    await userEvent.click(box())
    expect(save.mock.calls[0][0]).toEqual({ ...SAVED, reminder_days: 0 })
  })
})
