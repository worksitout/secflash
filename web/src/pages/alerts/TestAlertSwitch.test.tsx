// Tests for the test alert timer at the top of the Alerts page: hidden while no channel would get
// a test; off by default with the days picker locked; switching it on saves with the other
// follow-ups as saved; the picker saves the days; switching it off saves off; and testLine says
// when the next one goes out and which channels the newest test failed on, with no word about
// confirming.
// Uses: vitest, @testing-library/react, TestAlertSwitch. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { AlertChain } from '@/api/hooks-alert-chain'
import { optionTexts } from '@/test/select'
import { dateOnly } from '@/lib/utils'
import { TestAlertSwitch, testLine } from './TestAlertSwitch'

const save = vi.fn()
let chain: AlertChain

vi.mock('@/api/hooks-alert-chain', async (real) => ({
  ...(await real<typeof import('@/api/hooks-alert-chain')>()),
  useAlertChain: () => ({ isLoading: false, data: chain }),
  useSaveAlertChain: () => ({ mutate: save, isPending: false }),
}))

const SAVED = {
  test_enabled: false,
  test_days: 30,
  repeat_hours: 4,
  repeat_channel: null,
  reminder_days: 0,
}
const NEXT = '2026-12-02T09:00:00Z'
const SENT = '2026-11-25T09:00:00Z'

beforeEach(() => {
  save.mockReset()
  chain = {
    test: {
      enabled: false,
      days: 30,
      day_choices: [7, 14, 30, 90],
      channels: ['email', 'ntfy'],
      next_at: null,
      last: null,
    },
    follow_up: {
      repeat_hours: 4,
      repeat_channel: null,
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

const box = () => screen.getByLabelText('Send a test alert every')
const picker = () => screen.getByLabelText('How often to send a test alert')

describe('TestAlertSwitch', () => {
  it('is hidden while no channel would get a test', () => {
    chain.test.channels = []
    render(<TestAlertSwitch />)
    expect(screen.queryByTestId('test-alert-switch')).not.toBeInTheDocument()
  })

  it('is off by default, with the days locked, and saves on with the rest as saved', async () => {
    render(<TestAlertSwitch />)
    expect(box()).not.toBeChecked()
    expect(picker()).toBeDisabled()
    expect(screen.queryByTestId('test-alert-line')).not.toBeInTheDocument()
    await userEvent.click(box())
    expect(save.mock.calls[0][0]).toEqual({ ...SAVED, test_enabled: true })
  })

  it('offers 7, 14, 30 or 90 days while on and saves the pick', async () => {
    const user = userEvent.setup()
    chain.test.enabled = true
    chain.test.next_at = NEXT
    render(<TestAlertSwitch />)
    expect(box()).toBeChecked()
    expect(picker()).toHaveAttribute('data-value', '30')
    expect(await optionTexts(user, picker())).toEqual(['7 days', '14 days', '30 days', '90 days'])
    await user.click(screen.getByRole('option', { name: '7 days' }))
    expect(save.mock.calls.at(-1)?.[0]).toEqual({ ...SAVED, test_enabled: true, test_days: 7 })
    expect(screen.getByTestId('test-alert-line')).toHaveTextContent(
      `Next one on ${dateOnly(NEXT)}.`,
    )
  })

  it('saves off when switched off', async () => {
    chain.test.enabled = true
    render(<TestAlertSwitch />)
    await userEvent.click(box())
    expect(save.mock.calls[0][0]).toEqual({ ...SAVED, test_enabled: false })
  })
})

describe('testLine', () => {
  it('names the channels the newest test failed on, and the next one', () => {
    const test = { ...chain.test, enabled: true, next_at: NEXT }
    expect(testLine({ ...test, last: { id: 3, at: SENT, failed: [] } })).toBe(
      `Next one on ${dateOnly(NEXT)}.`,
    )
    const failed = testLine({ ...test, last: { id: 3, at: SENT, failed: ['email', 'ntfy'] } })
    expect(failed).toBe(
      `The test alert on ${dateOnly(SENT)} failed on Email and ntfy. Next one on ${dateOnly(NEXT)}.`,
    )
    expect(failed).not.toMatch(/confirm/i)
  })

  it('says nothing while off with nothing failed', () => {
    expect(testLine(chain.test)).toBeNull()
    const off = { ...chain.test, last: { id: 3, at: SENT, failed: ['webhook'] } }
    expect(testLine(off)).toBe(`The test alert on ${dateOnly(SENT)} failed on Webhook.`)
  })
})
