// Tests for the channel line on Alerts → What to alert on: every channel is a rectangle of its
// own, with a check and "Connected" when connected and a cross, "Not connected" and a dashed line
// when not; its logo and name open the Integrations pop-up on that channel. A connected channel has Test,
// which sends to that channel only and shows what the worker did (sent, or the error). A channel
// whose last send failed is marked and offers Remove, which clears its saved address after a
// confirm; email and channels that work have no Remove.
// Uses: vitest, @testing-library/react, ChannelLine. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { MemoryRouter, useLocation } from 'react-router'
import { testOutcome } from '@/lib/alertDelivery'
import { ChannelLine } from './ChannelLine'

type Test = {
  mutate: (channel: string) => void
  isPending: boolean
  isError: boolean
  error: unknown
  data: string | null | undefined
}
const sent = vi.fn()
const put = vi.fn(() => Promise.resolve(true))
let results: Record<string, string | null> = {}
let pending: string[] = []

vi.mock('@/api/hooks-alerts', () => ({
  useAlertRules: () => ({
    data: {
      channels: [
        { channel: 'email', connected: true, last_error: true },
        { channel: 'telegram', connected: true, last_error: false },
        { channel: 'slack', connected: false, last_error: false },
        { channel: 'discord', connected: true, last_error: true },
      ],
    },
  }),
  // One per channel row, in the order above: each keeps its own result.
  useTestChannel: (): Test => {
    const [state, setState] = useState<{ channel?: string }>({})
    const channel = state.channel
    return {
      mutate: (ch) => {
        sent(ch)
        setState({ channel: ch })
      },
      isPending: channel !== undefined && pending.includes(channel),
      isError: false,
      error: null,
      data: channel === undefined ? undefined : results[channel],
    }
  },
}))
vi.mock('@/pages/integrations/useSave', () => ({ useSave: () => ({ put, busy: false }) }))

function Where() {
  return <div data-testid="where">{useLocation().search}</div>
}

function setup() {
  return render(
    <MemoryRouter>
      <ChannelLine />
      <Where />
    </MemoryRouter>,
  )
}
const row = (channel: string) => within(screen.getByTestId(`sent-${channel}`))

describe('ChannelLine', () => {
  beforeEach(() => {
    sent.mockClear()
    put.mockClear()
    results = {}
    pending = []
  })

  it('marks each channel connected or not', () => {
    setup()
    expect(row('telegram').getByLabelText('connected')).toBeTruthy()
    expect(row('slack').getByLabelText('not connected')).toBeTruthy()
    expect(row('discord').getByLabelText('last send failed')).toBeTruthy()
    // Not by colour alone: the words, and a dashed line with no fill when not connected.
    expect(row('telegram').getByText('Connected')).toBeInTheDocument()
    expect(row('slack').getByText('Not connected')).toBeInTheDocument()
    expect(row('discord').getByText('Send failed')).toBeInTheDocument()
    expect(screen.getByTestId('sent-slack').className).toMatch(/border-dashed/)
    expect(screen.getByTestId('sent-telegram').className).not.toMatch(/border-dashed/)
    expect(screen.queryByRole('link', { name: 'Integrations' })).toBeNull()
  })

  it('opens the Integrations pop-up on a channel from its logo and name', async () => {
    setup()
    expect(screen.getAllByRole('listitem')).toHaveLength(4)
    for (const [channel, name] of [
      ['discord', 'Discord'],
      ['slack', 'Slack'],
      ['email', 'Email'],
    ]) {
      expect(row(channel).getByRole('link', { name }).getAttribute('href')).toMatch(
        new RegExp(`\\?integrations=${channel}$`),
      )
    }
    await userEvent.click(row('discord').getByRole('link', { name: 'Discord' }))
    expect(screen.getByTestId('where')).toHaveTextContent('?integrations=discord')
    expect(sent).not.toHaveBeenCalled()
  })

  it('tests one connected channel and shows what really happened', async () => {
    results = { telegram: 'sent', discord: 'error: HTTPStatusError' }
    setup()
    expect(row('slack').queryByRole('button', { name: 'Test Slack' })).toBeNull()
    await userEvent.click(row('telegram').getByRole('button', { name: 'Test Telegram' }))
    expect(sent).toHaveBeenCalledWith('telegram')
    expect(row('telegram').getByText('Sent')).toBeInTheDocument()
    await userEvent.click(row('discord').getByRole('button', { name: 'Test Discord' }))
    expect(sent).toHaveBeenLastCalledWith('discord')
    expect(row('discord').getByText('Failed: HTTPStatusError')).toBeInTheDocument()
    expect(row('telegram').queryByText(/Failed/)).toBeNull()
  })

  it('says Testing while the worker has not answered', async () => {
    pending = ['telegram']
    setup()
    await userEvent.click(row('telegram').getByRole('button', { name: 'Test Telegram' }))
    expect(row('telegram').getByRole('button', { name: 'Test Telegram' })).toBeDisabled()
    expect(row('telegram').getByRole('button', { name: 'Test Telegram' })).toHaveTextContent(
      'Testing...',
    )
  })

  it('removes a dead channel after a confirm', async () => {
    setup()
    expect(row('telegram').queryByRole('button', { name: /Remove/ })).toBeNull()
    expect(row('email').queryByRole('button', { name: /Remove/ })).toBeNull()
    await userEvent.click(row('discord').getByRole('button', { name: 'Remove Discord' }))
    expect(put).not.toHaveBeenCalled()
    const dialog = within(await screen.findByRole('dialog'))
    expect(dialog.getByText('Remove Discord?')).toBeInTheDocument()
    await userEvent.click(dialog.getByRole('button', { name: 'Remove' }))
    expect(put).toHaveBeenCalledWith({ discord_webhook_url: '' }, 'Discord removed')
  })

  it('puts each state the worker records into words', () => {
    expect(testOutcome('sent')).toEqual({ ok: true, text: 'Sent' })
    expect(testOutcome('skipped')).toEqual({ ok: false, text: 'Skipped by its rule' })
    expect(testOutcome('off')).toEqual({ ok: false, text: 'Not connected' })
    expect(testOutcome('error: ConnectTimeout')).toEqual({
      ok: false,
      text: 'Failed: ConnectTimeout',
    })
    expect(testOutcome(null)).toEqual({ ok: false, text: 'No answer yet' })
  })
})
