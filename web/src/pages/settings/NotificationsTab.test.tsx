// Tests for Settings → Notifications: with no channel connected it says so and links to
// Integrations; each connected channel shows its rule in a line, what it holds back, Test and
// Edit rule; the rules editor saves picked apps, kinds, the severity floor, quiet hours and the
// rate limit (kinds off for everyone can't be picked, the site-down exception is shown, Reset
// puts the default back); a member sees only the note; the weekly digest card is left out while
// it is hidden (lib/digest); and the rule helpers in words.
// Uses: vitest, @testing-library/react, NotificationsTab, ChannelRuleDialog (ruleProblem),
// lib/channelRules, AdminOnly (RoleContext). Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { AlertRules, ChannelRules } from '@/api/types'
import { RoleContext } from '@/components/AdminOnly'
import { DEFAULT_RULE, heldText, ruleSummary } from '@/lib/channelRules'
import { ruleProblem } from './ChannelRuleDialog'
import { NotificationsTab } from './NotificationsTab'
import { pickOption } from '@/test/select'

const saveRule = vi.fn()
const sendTest = vi.fn()
const KINDS = ['app_down', 'new_critical', 'score_dropped', 'mcp_approval']
const rule = (over: Partial<ChannelRules['rule']> = {}): ChannelRules['rule'] => ({
  ...DEFAULT_RULE,
  is_default: true,
  holding_until: null,
  holding_because: null,
  ...over,
})
const channel = (name: string, connected: boolean, over: Partial<ChannelRules> = {}) =>
  ({ channel: name, connected, held: 0, rule: rule(), ...over }) as ChannelRules
let rules: AlertRules

// The weekly digest card has its own tests (DigestCard.test.tsx).
vi.mock('./DigestCard', () => ({ DigestCard: () => <div>digest card</div> }))
// So does the follow-up card (FollowUpCards.test.tsx).
vi.mock('./FollowUpCards', () => ({ FollowUpCards: () => null }))
vi.mock('@/api/hooks-alerts', () => ({
  useSettings: () => ({
    isLoading: false,
    data: { values: { alerts_enabled: 'app_down,new_critical,score_dropped' }, secrets_set: {} },
  }),
  useAlertKinds: () => ({ isLoading: false, data: KINDS }),
  useAlertRules: () => ({ isLoading: false, data: rules }),
  useSaveSettings: () => ({ mutate: vi.fn(), isPending: false }),
  useSaveAlertRule: () => ({ mutate: saveRule, isPending: false }),
  useSendTestAlert: () => ({ mutate: sendTest, isPending: false }),
}))

function base(channels: ChannelRules[]): AlertRules {
  return {
    time_zone: 'UTC',
    always_now: ['app_down'],
    daily_cap: 10,
    daily_cap_text: 'Each channel sends at most 10 alerts of one kind a day.',
    always_now_text:
      'Site down is always sent right away, even in quiet hours or over the rate limit.',
    kinds: KINDS.map((kind) => ({ kind, on: kind !== 'mcp_approval' })),
    apps: [
      { id: 1, name: 'Blog' },
      { id: 2, name: 'Shop' },
    ],
    channels,
  }
}

function show() {
  render(
    <MemoryRouter>
      <NotificationsTab />
    </MemoryRouter>,
  )
}

beforeEach(() => {
  saveRule.mockReset()
  sendTest.mockReset()
})

describe('NotificationsTab', () => {
  it('says plainly when no channel is connected and links to Integrations', () => {
    rules = base(['email', 'ntfy', 'telegram', 'webhook'].map((c) => channel(c, false)))
    show()
    expect(screen.getByText('No alert channel is connected')).toBeInTheDocument()
    // Hidden for now (WEEKLY_DIGEST_ON in lib/digest).
    expect(screen.queryByText('digest card')).not.toBeInTheDocument()
    const link = screen.getByRole('link', { name: /Connect one in Integrations/ })
    // On the Integrations pop-up's Alert channels category.
    expect(link.getAttribute('href')).toMatch(/\?integrations=channels$/)
    expect(screen.queryByRole('button', { name: /Edit rule/ })).not.toBeInTheDocument()
  })

  it('lists connected channels with their rule, what they hold, and Test', async () => {
    const user = userEvent.setup()
    rules = base([
      channel('email', false),
      channel('ntfy', true, {
        held: 3,
        rule: rule({
          is_default: false,
          quiet_start: '22:00',
          quiet_end: '07:00',
          quiet_tz: 'Europe/Zagreb',
          rate_minutes: 15,
          holding_until: '2026-10-19T05:00:00Z',
          holding_because: 'quiet',
        }),
      }),
      channel('telegram', false),
      channel('webhook', true),
    ])
    show()
    const ntfy = screen.getByTestId('channel-ntfy')
    expect(
      within(ntfy).getByText(
        'All apps · every kind that is on · any severity · quiet 22:00–07:00 (Europe/Zagreb) · 1 message per 15 min',
      ),
    ).toBeInTheDocument()
    expect(within(ntfy).getByText(/3 alerts waiting until .* \(quiet hours\)/)).toBeInTheDocument()
    expect(within(screen.getByTestId('channel-webhook')).getByText('Default rule')).toBeVisible()
    expect(screen.queryByText(/Not connected/)).toBeNull()
    // The test alert to every channel is on the Alerts page only.
    expect(screen.queryByRole('button', { name: /Send test alert/ })).toBeNull()
    await user.click(within(ntfy).getByRole('button', { name: 'Test ntfy' }))
    expect(sendTest.mock.calls[0][0]).toBe('ntfy')
  })

  it('edits a rule: apps, kinds, severity, quiet hours and rate limit', async () => {
    const user = userEvent.setup()
    rules = base([channel('ntfy', true)])
    show()
    await user.click(screen.getByRole('button', { name: /Edit rule/ }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByText(/Site down is always sent right away/)).toBeInTheDocument()

    await user.click(within(dialog).getByLabelText('Only the apps I pick'))
    expect(within(dialog).getByText('Pick at least one app, or All apps.')).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'Save rule' })).toBeDisabled()
    await user.click(within(dialog).getByLabelText('Shop'))

    await user.click(within(dialog).getByLabelText('Only these kinds'))
    // A kind off for everyone can't be picked here.
    expect(within(dialog).getByLabelText(/MCP approval/)).toBeDisabled()
    await user.click(within(dialog).getByLabelText('Score dropped'))

    await pickOption(user, within(dialog).getByLabelText('Lowest severity sent'), 'critical')
    await user.click(within(dialog).getByLabelText(/Hold alerts during quiet hours/))
    await pickOption(user, within(dialog).getByLabelText('Time zone'), '')
    const rate = within(dialog).getByLabelText(/Rate limit/)
    await user.clear(rate)
    await user.type(rate, '30')
    await user.click(within(dialog).getByRole('button', { name: 'Save rule' }))

    expect(saveRule).toHaveBeenCalledTimes(1)
    expect(saveRule.mock.calls[0][0]).toEqual({
      channel: 'ntfy',
      rule: {
        all_apps: false,
        app_ids: [2],
        kinds: ['app_down', 'new_critical'],
        min_severity: 'critical',
        quiet_start: '22:00',
        quiet_end: '07:00',
        quiet_tz: null,
        rate_minutes: 30,
      },
    })
  })

  it('resets a rule to the default', async () => {
    const user = userEvent.setup()
    rules = base([
      channel('ntfy', true, {
        rule: rule({ is_default: false, min_severity: 'medium', rate_minutes: 5 }),
      }),
    ])
    show()
    await user.click(screen.getByRole('button', { name: /Edit rule/ }))
    const dialog = screen.getByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Reset to default' }))
    await user.click(within(dialog).getByRole('button', { name: 'Save rule' }))
    expect(saveRule.mock.calls[0][0]).toEqual({ channel: 'ntfy', rule: DEFAULT_RULE })
  })

  it('shows a member only the note', () => {
    rules = base([channel('ntfy', true)])
    render(
      <MemoryRouter>
        <RoleContext.Provider value={false}>
          <NotificationsTab />
        </RoleContext.Provider>
      </MemoryRouter>,
    )
    expect(screen.getByText(/Admins only/)).toBeInTheDocument()
  })
})

describe('channel rule helpers', () => {
  it('sums a rule up in words', () => {
    expect(ruleSummary(DEFAULT_RULE, 'UTC')).toBe('All apps · every kind that is on · any severity')
    expect(
      ruleSummary(
        {
          ...DEFAULT_RULE,
          all_apps: false,
          app_ids: [1],
          kinds: ['app_down', 'new_leak'],
          min_severity: 'medium',
          quiet_start: '23:00',
          quiet_end: '06:00',
          rate_minutes: 10,
        },
        'UTC',
      ),
    ).toBe('1 app · 2 kinds · medium and up · quiet 23:00–06:00 (UTC) · 1 message per 10 min')
  })

  it('says what a channel holds and what stops a rule from saving', () => {
    const t = () => '07:00'
    expect(heldText(channel('ntfy', true), t)).toBe('')
    expect(heldText(channel('ntfy', true, { held: 1 }), t)).toBe(
      '1 alert waiting, going out shortly',
    )
    expect(
      heldText(
        channel('ntfy', true, {
          held: 2,
          rule: rule({ holding_until: 'x', holding_because: 'rate' }),
        }),
        t,
      ),
    ).toBe('2 alerts waiting until 07:00 (rate limit)')
    expect(ruleProblem(DEFAULT_RULE)).toBe('')
    expect(ruleProblem({ ...DEFAULT_RULE, quiet_start: '22:00' })).toMatch(/start and an end/)
    expect(ruleProblem({ ...DEFAULT_RULE, quiet_start: '07:00', quiet_end: '07:00' })).toMatch(
      /same time/,
    )
    expect(ruleProblem({ ...DEFAULT_RULE, rate_minutes: 2000 })).toMatch(/0 to 1440/)
  })
})
