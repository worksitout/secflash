// Tests for Alerts → What to alert on: a closed group says what is on, the group box switches the
// whole group (and shows the mixed state), an opened group has one box per topic and its number,
// a number outside its range blocks Save, Save sends the topics and the numbers, and Reset to
// default asks first (saying channels stay), then shows the defaults that came back. The topics
// that start off (App is slow, CPU load) show unticked with their number and tick on.
// Uses: vitest, @testing-library/react, AlertTopics. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { AlertTopics as Topics } from '@/api/types'
import { AlertTopics, groupSummary, numberProblem } from './AlertTopics'

const save = vi.fn()
const reset = vi.fn()
const topic = (
  id: string,
  label: string,
  on: boolean,
  number: Topics['groups'][0]['topics'][0]['number'] = null,
) => ({
  id,
  label,
  on,
  default_on: id !== 'app_changed',
  number,
})
const disk = {
  key: 'alert_disk_pct',
  value: 90,
  default: 90,
  low: 50,
  high: 99,
  before: 'at',
  after: '% full',
}
const data: Topics = {
  groups: [
    {
      id: 'uptime',
      label: 'Uptime',
      topics: [topic('app_down', 'App down', true), topic('app_up', 'App back up', true)],
    },
    {
      id: 'server',
      label: 'Server',
      topics: [
        topic('server_disk', 'Disk filling up', true, disk),
        topic('app_changed', 'App changed', false),
      ],
    },
  ],
}

const hooks = vi.hoisted(() => ({ data: null as unknown }))

vi.mock('@/api/hooks-alerts', () => ({
  useAlertTopics: () => ({ isLoading: false, data: hooks.data }),
  useSaveAlertTopics: () => ({ mutate: save, isPending: false }),
  useResetAlertTopics: () => ({ mutate: reset, isPending: false }),
}))

beforeEach(() => {
  save.mockReset()
  reset.mockReset()
  hooks.data = data
})

const slow = {
  key: 'alert_slow_ms',
  value: 2000,
  default: 2000,
  low: 300,
  high: 9000,
  before: 'over',
  after: 'ms',
}
const cpu = {
  key: 'alert_cpu_pct',
  value: 90,
  default: 90,
  low: 50,
  high: 99,
  before: 'at',
  after: '% for 15 minutes',
}
const startsOff = (id: string, label: string, number: typeof slow | null = null) => ({
  ...topic(id, label, false, number),
  default_on: false,
})
const more: Topics = {
  groups: [
    {
      id: 'uptime',
      label: 'Uptime',
      topics: [topic('app_down', 'App down', true), startsOff('app_slow', 'App is slow', slow)],
    },
    {
      id: 'issues',
      label: 'Issues',
      topics: [
        topic('new_critical', 'New critical issue', true),
        startsOff('new_medium', 'New medium issue'),
      ],
    },
    {
      id: 'threats',
      label: 'Threats',
      topics: [
        topic('threat_critical', 'Critical hole in something you run', true),
        startsOff('threat_other', 'New hole in a library you use'),
        startsOff('threat_server', 'New hole in server software'),
      ],
    },
    {
      id: 'server',
      label: 'Server',
      topics: [
        topic('server_disk', 'Disk filling up', true, disk),
        startsOff('server_cpu', 'CPU load', cpu),
      ],
    },
  ],
}

describe('AlertTopics', () => {
  it('says in a line what each closed group has on', () => {
    render(<AlertTopics />)
    expect(screen.getByText('3 of 4 on')).toBeInTheDocument()
    expect(screen.getByText('App down, App back up')).toBeInTheDocument()
    expect(screen.getByText('Disk filling up (90%)')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('switches a whole group with its box and saves the result', async () => {
    const user = userEvent.setup()
    render(<AlertTopics />)
    const server = screen.getByRole('checkbox', { name: 'Server' }) as HTMLInputElement
    expect(server.indeterminate).toBe(true)
    await user.click(screen.getByRole('checkbox', { name: 'Uptime' }))
    await user.click(server)
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(save.mock.calls[0][0]).toEqual({
      on: ['server_disk', 'app_changed'],
      numbers: { alert_disk_pct: 90 },
    })
  })

  it('opens a group to its topics and refuses a number outside the range', async () => {
    const user = userEvent.setup()
    render(<AlertTopics />)
    const group = screen.getByTestId('group-server')
    await user.click(within(group).getByRole('button', { name: /Server/ }))
    const field = within(group).getByRole('spinbutton')
    await user.clear(field)
    await user.type(field, '20')
    expect(within(group).getByText('50 to 99')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
    await user.clear(field)
    await user.type(field, '80')
    await user.click(within(group).getByRole('checkbox', { name: 'App changed' }))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(save.mock.calls[0][0].numbers).toEqual({ alert_disk_pct: 80 })
    expect(save.mock.calls[0][0].on).toContain('app_changed')
  })

  it('can discard a change', async () => {
    const user = userEvent.setup()
    render(<AlertTopics />)
    await user.click(screen.getByRole('checkbox', { name: 'Uptime' }))
    expect(screen.getByText('1 of 4 on')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Discard changes' }))
    expect(screen.getByText('3 of 4 on')).toBeInTheDocument()
  })

  it('resets to the defaults only after a confirm that says channels stay', async () => {
    const user = userEvent.setup()
    // Saved: App down off, the disk at 70. The defaults: both on, the disk at 90.
    hooks.data = {
      groups: [
        {
          ...data.groups[0],
          topics: [topic('app_down', 'App down', false), data.groups[0].topics[1]],
        },
        {
          ...data.groups[1],
          topics: [
            topic('server_disk', 'Disk filling up', true, { ...disk, value: 70 }),
            data.groups[1].topics[1],
          ],
        },
      ],
    }
    // Like the real hook: the saved list becomes the defaults, then onSuccess.
    reset.mockImplementation((_: unknown, opts: { onSuccess: (t: Topics) => void }) => {
      hooks.data = data
      opts.onSuccess(data)
    })
    const { rerender } = render(<AlertTopics />)
    expect(screen.getByText('2 of 4 on')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Reset to default' }))
    const dialog = screen.getByRole('dialog', { name: 'Reset alert settings?' })
    expect(dialog).toHaveTextContent('Alert channels and their keys are not changed.')
    expect(reset).not.toHaveBeenCalled()
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(reset).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'Reset to default' }))
    await user.click(screen.getByRole('button', { name: 'Reset' }))
    expect(reset).toHaveBeenCalledOnce()
    rerender(<AlertTopics />) // the query now holds what came back
    // The list shows what came back: the new-install defaults, nothing left to save.
    expect(screen.getByText('3 of 4 on')).toBeInTheDocument()
    expect(screen.getByText('Disk filling up (90%)')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
    expect(save).not.toHaveBeenCalled()
  })

  it('has nothing to reset while the saved list is the default', () => {
    render(<AlertTopics />)
    expect(screen.getByRole('button', { name: 'Reset to default' })).toBeDisabled()
  })

  it('shows the topics that start off unticked and saves them once ticked', async () => {
    const user = userEvent.setup()
    hooks.data = more
    render(<AlertTopics />)
    expect(screen.getByText('4 of 9 on')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Reset to default' })).toBeDisabled()
    for (const id of ['uptime', 'issues', 'threats', 'server']) {
      const group = screen.getByTestId(`group-${id}`)
      await user.click(within(group).getByRole('button'))
    }
    for (const name of [
      'App is slow',
      'New medium issue',
      'New hole in a library you use',
      'New hole in server software',
      'CPU load',
    ]) {
      expect(screen.getByRole('checkbox', { name })).not.toBeChecked()
    }
    const field = screen.getByRole('spinbutton', { name: 'App is slow: ms' })
    expect(field).toBeDisabled()
    expect(field).toHaveValue(2000)
    await user.click(screen.getByRole('checkbox', { name: 'App is slow' }))
    await user.click(screen.getByRole('checkbox', { name: 'CPU load' }))
    await user.click(screen.getByRole('checkbox', { name: 'New hole in server software' }))
    await user.clear(field)
    await user.type(field, '10000')
    expect(screen.getByText('300 to 9000')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
    await user.clear(field)
    await user.type(field, '1500')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(save.mock.calls[0][0]).toEqual({
      on: [
        'app_down',
        'new_critical',
        'threat_critical',
        'server_disk',
        'app_slow',
        'server_cpu',
        'threat_server',
      ],
      numbers: { alert_slow_ms: 1500, alert_disk_pct: 90, alert_cpu_pct: 90 },
    })
  })

  it('has the helpers in words', () => {
    const [, server] = data.groups
    expect(groupSummary(server, new Set(), {})).toBe('Off')
    expect(groupSummary(server, new Set(['server_disk']), { alert_disk_pct: '75' })).toBe(
      'Disk filling up (75%)',
    )
    expect(numberProblem(server.topics[0], '99')).toBe('')
    expect(numberProblem(server.topics[0], '9.5')).toBe('50 to 99')
    expect(numberProblem(server.topics[1], '')).toBe('')
    const [uptime, , , machine] = more.groups
    const on = new Set(['app_slow', 'server_cpu'])
    expect(groupSummary(uptime, on, {})).toBe('App is slow (2000 ms)')
    expect(groupSummary(machine, on, { alert_cpu_pct: '80' })).toBe('CPU load (80%)')
  })
})
