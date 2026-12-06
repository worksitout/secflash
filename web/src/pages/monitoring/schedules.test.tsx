// Tests for the Schedules page: each timed thing with how often it runs and when next, the picker
// sending only what the API offers, Off saying plainly that nothing will look, attack-style checks
// as manual only with no picker, uptime's Gatus limit, reports linking to where they're set, and a
// member reading without a picker.
// Uses: vitest, @testing-library/react, react-router, SchedulesPage, AdminOnly (RoleContext).
// Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { RoleContext } from '@/components/AdminOnly'
import { SchedulesPage } from './SchedulesPage'
import userEvent from '@testing-library/user-event'
import { optionTexts, pickOption } from '@/test/select'

const saveTimer = vi.fn()
const saveUptime = vi.fn()
let board: Record<string, unknown>

vi.mock('@/api/hooks-schedules', () => ({
  useSchedules: () => ({ data: board, isLoading: false }),
  useSaveSchedule: () => ({ mutate: saveTimer, isPending: false }),
  useSaveUptime: () => ({ mutate: saveUptime, isPending: false }),
}))

// The weekly digest is hidden for now (lib/digest); its row is tested with the switch on.
vi.mock('@/lib/digest', () => ({ WEEKLY_DIGEST_ON: true }))

vi.mock('./sources', () => ({
  useMonitorSources: () => ({ ready: true, projects: [], apps: [], repos: [], servers: [] }),
}))

const inMinutes = (n: number) => new Date(Date.now() + n * 60_000).toISOString()

const check = (over: Record<string, unknown> = {}) => ({
  key: 'health',
  group: 'checks',
  label: 'Machine health',
  what: 'Memory, swap, load and disks.',
  minutes: 5,
  default_minutes: 5,
  min_minutes: 1,
  max_minutes: 60,
  can_turn_off: false,
  off_note: '',
  every: 'every 5 minutes',
  last_at: null,
  next_at: inMinutes(3),
  note: '',
  options: [
    { minutes: 1, label: 'every minute' },
    { minutes: 5, label: 'every 5 minutes' },
    { minutes: 15, label: 'every 15 minutes' },
  ],
  ...over,
})

const threats = (over: Record<string, unknown> = {}) =>
  check({
    key: 'threats',
    label: 'Threat matching',
    what: 'New advisories.',
    minutes: 60,
    default_minutes: 60,
    can_turn_off: true,
    off_note: 'Nothing will look for new holes in what you run.',
    every: 'every hour',
    options: [
      { minutes: 60, label: 'every hour' },
      { minutes: 0, label: 'off' },
    ],
    ...over,
  })

function base(): Record<string, unknown> {
  return {
    checks: [
      check(),
      threats(),
      check({
        key: 'cloud_hetzner',
        group: 'hosting',
        label: 'Hetzner Cloud',
        what: 'Read-only check.',
        note: 'Not connected.',
        next_at: null,
      }),
    ],
    uptime: [
      {
        kind: 'app',
        id: 3,
        name: 'shop',
        host: 'shop.example',
        minutes: 5,
        default_minutes: 1,
        min_minutes: 1,
        max_minutes: 30,
        every: 'every 5 minutes',
        note: '',
        href: '/apps/3/uptime',
        options: [
          { minutes: 1, label: 'every minute' },
          { minutes: 5, label: 'every 5 minutes' },
          { minutes: 10, label: 'every 10 minutes' },
        ],
      },
    ],
    reports: [
      {
        kind: 'app',
        id: 3,
        name: 'shop',
        every: 'weekly',
        last_at: null,
        next_at: inMinutes(600),
        note: '',
        href: '/apps/3/settings',
      },
    ],
    digest: { every: 'off', next_at: null, href: '/settings/notifications' },
    follow_ups: [
      {
        key: 'test',
        name: 'Test alert',
        every: 'every 30 days',
        last_at: null,
        next_at: '2026-12-01T08:00:00Z',
        href: '/alerts',
      },
      {
        key: 'repeat',
        name: 'Unopened critical alert, sent again',
        every: 'after 4 hours, then 8 and 16',
        last_at: null,
        next_at: null,
        href: '/settings/notifications',
      },
    ],
    manual: [
      { kind: 'zap_full', label: 'Deep scan (ZAP full, attack mode)', why: 'Sends real attacks.' },
      { kind: 'load_test', label: 'Load test (Locust)', why: 'Sends real attacks.' },
    ],
    quiet_hours: 'Quiet hours only hold back alerts.',
  }
}

function open(tab = '', admin = true) {
  render(
    <RoleContext.Provider value={admin}>
      <MemoryRouter initialEntries={[`/monitoring/schedules${tab && `?tab=${tab}`}`]}>
        <SchedulesPage />
      </MemoryRouter>
    </RoleContext.Provider>,
  )
}

beforeEach(() => {
  board = base()
  saveTimer.mockClear()
  saveUptime.mockClear()
})

describe('the checks', () => {
  it('shows each thing on one line: its name, how often it runs and when next', () => {
    open()
    const row = screen.getByTestId('timer-health')
    expect(row).toHaveTextContent('Machine health')
    expect(row).not.toHaveTextContent('Memory, swap, load and disks.')
    expect(row).toHaveTextContent('Every 5 minutes')
    expect(row).toHaveTextContent('in 3 minutes')
  })

  it('keeps the description behind an "i" that a click opens', () => {
    open()
    const about = within(screen.getByTestId('timer-health')).getByRole('button', {
      name: 'About Machine health',
    })
    expect(about).toHaveAttribute('aria-expanded', 'false')
    fireEvent.click(about)
    expect(about).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getAllByText('Memory, swap, load and disks.').length).toBeGreaterThan(0)
  })

  it('offers only the API options and saves the pick', async () => {
    open()
    const picker = screen.getByRole('combobox', { name: 'How often: Machine health' })
    expect(await optionTexts(userEvent, picker)).toEqual([
      'Every minute',
      'Every 5 minutes (default)',
      'Every 15 minutes',
    ])
    await userEvent.keyboard('{Escape}')
    await pickOption(userEvent, picker, '15')
    expect(saveTimer.mock.calls[0][0]).toEqual({ key: 'health', minutes: 15 })
  })

  it('says plainly that nothing will look when a check is off', () => {
    board.checks = [threats({ minutes: 0, every: 'off', next_at: null })]
    open()
    const row = screen.getByTestId('timer-threats')
    expect(row).toHaveTextContent('Off')
    expect(row).toHaveTextContent('Nothing will look for new holes in what you run.')
  })

  it('stays quiet about Off while the check runs', () => {
    open()
    expect(screen.queryByText(/Nothing will look/)).not.toBeInTheDocument()
  })

  it('says why a check can not run yet', () => {
    open()
    expect(screen.getByTestId('timer-cloud_hetzner')).toHaveTextContent('Not connected.')
  })

  it('shows attack-style checks as manual only, with no picker', () => {
    open()
    const row = screen.getByTestId('manual-zap_full')
    expect(row).toHaveTextContent('Manual only')
    expect(within(row).queryByRole('combobox')).not.toBeInTheDocument()
    expect(screen.getByTestId('manual-load_test')).toHaveTextContent('Manual only')
  })

  it('has one link to the alert quiet hours, and no sentence about them', () => {
    open()
    expect(screen.getByRole('link', { name: 'Alert quiet hours' })).toHaveAttribute(
      'href',
      '/settings/notifications',
    )
    expect(screen.queryByText(/Quiet hours only hold back alerts/)).toBeNull()
  })
})

describe('uptime', () => {
  it('keeps a saved timing, offers every minute as the default, and saves per app', async () => {
    open('uptime')
    const picker = screen.getByRole('combobox', { name: 'How often: shop' })
    expect(await optionTexts(userEvent, picker)).toEqual([
      'Every minute (default)',
      'Every 5 minutes',
      'Every 10 minutes',
    ])
    await userEvent.keyboard('{Escape}')
    expect(picker).toHaveAttribute('data-value', '5')
    expect(screen.getByTestId('uptime-app-3')).toHaveTextContent('Within 5 minutes')
    await pickOption(userEvent, picker, '10')
    expect(saveUptime.mock.calls[0][0]).toEqual({ kind: 'app', id: 3, minutes: 10 })
  })

  it('says so when there is nothing to watch', () => {
    board.uptime = []
    open('uptime')
    expect(screen.getByText('Nothing to watch yet')).toBeInTheDocument()
  })
})

describe('reports and audits', () => {
  it('links to where they are set instead of a picker', () => {
    open('reports')
    const row = screen.getByTestId('report-app-3')
    expect(row).toHaveTextContent('Weekly')
    expect(within(row).getByRole('link', { name: 'Change' })).toHaveAttribute(
      'href',
      '/apps/3/settings',
    )
    expect(within(row).queryByRole('combobox')).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Change the digest' })).toHaveAttribute(
      'href',
      '/settings/notifications',
    )
    // The alert follow-ups are read-only rows too, linking to where each is set.
    const test = screen.getByTestId('follow-up-test')
    expect(test).toHaveTextContent('Test alert')
    expect(test).toHaveTextContent(/every 30 days/i)
    expect(within(test).getByRole('link', { name: 'Change' })).toHaveAttribute('href', '/alerts')
    expect(screen.getByTestId('follow-up-repeat')).toHaveTextContent(
      /after 4 hours, then 8 and 16/i,
    )
    expect(within(test).queryByRole('combobox')).not.toBeInTheDocument()
  })
})

describe('a member', () => {
  it('reads every timing but gets no picker', () => {
    open('', false)
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument()
    expect(screen.getByTestId('timer-health')).toHaveTextContent('Every 5 minutes')
    expect(screen.getByText(/Admins only/)).toBeInTheDocument()
  })
})
