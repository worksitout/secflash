// Tests for the Alerts page: admins get one "Send test alert", in the header; other users don't;
// clicking it sends the test; the Integrations button and Set up delivery open the pop-up on its
// Alert channels category. Nothing about drills or confirmations is left. Ticked alerts are
// marked seen together. Filters (kind, app, unseen only) live in the URL and reach the API; Load
// more fetches the next page; Mark all seen marks what the list shows. Admins get a second sidebar
// (Alerts with the unseen count, What to alert on, Message text, in ?tab=); a member gets the feed
// alone. What to alert on starts with the "still open" reminder switch, then the test alert timer
// (while a channel would get a test), above which channels are connected and the topics.
// Uses: vitest, @testing-library/react, react-router MemoryRouter, AlertsPage. Used by: `pnpm test`.
import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router'
import AlertsPage from './AlertsPage'
import { pickOption } from '@/test/select'

let admin = true
let alerts: Record<string, unknown>[] = []
let more = false
let lastQuery: Record<string, unknown> = {}
const send = vi.fn()
const markMany = vi.fn()
const markAll = vi.fn()
const fetchNextPage = vi.fn()
let testChannels = ['ntfy']
vi.mock('@/api/hooks-alert-chain', () => ({
  useAlertChain: (enabled = true) => ({
    data: enabled
      ? {
          test: {
            enabled: false,
            days: 30,
            day_choices: [7, 14, 30, 90],
            channels: testChannels,
            next_at: null,
            last: null,
          },
          follow_up: { reminder_days: 0, reminder_choices: [3, 5, 7, 14] },
        }
      : undefined,
  }),
  chainBody: () => ({}),
  useSaveAlertChain: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock('@/api/hooks', () => ({
  useMe: () => ({ data: { is_admin: admin } }),
  useApps: () => ({ data: [{ id: 1, name: 'Shop' }] }),
}))
vi.mock('@/api/hooks-alerts', () => ({
  useAlertPages: (q: Record<string, unknown>) => {
    lastQuery = q
    return {
      isLoading: false,
      data: { pages: [alerts] },
      hasNextPage: more,
      isFetchingNextPage: false,
      fetchNextPage,
    }
  },
  useAlertKinds: () => ({ data: ['app_down', 'new_leak'] }),
  useUnseenCount: () => ({ data: 3 }),
  useMarkAllSeen: () => ({ mutate: markAll, isPending: false }),
  useMarkManySeen: () => ({ mutate: markMany, isPending: false }),
  useMarkSeen: () => ({ mutate: vi.fn() }),
  useSendTestAlert: () => ({ mutate: send, isPending: false }),
}))

vi.mock('./ChannelLine', () => ({ ChannelLine: () => <p>Channel line</p> }))
vi.mock('./AlertTopics', () => ({ AlertTopics: () => <p>Alert topics</p> }))
vi.mock('./MessageTexts', () => ({ MessageTexts: () => <p>Message texts</p> }))

function Where() {
  return <div data-testid="where">{useLocation().search}</div>
}

function setup(url = '/alerts') {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <AlertsPage />
      <Where />
    </MemoryRouter>,
  )
}

const alert = (id: number, seen: boolean) => ({
  id,
  at: '2026-10-17T08:00:00Z',
  app_id: 1,
  app_name: 'Shop',
  finding_id: null,
  kind: 'app_down',
  title: `Alert ${id}`,
  message: '',
  seen_at: seen ? '2026-10-17T09:00:00Z' : null,
  delivery: {},
})

describe('alerts page', () => {
  it('offers admins one test alert button, in the header', async () => {
    admin = true
    alerts = []
    setup()
    const buttons = screen.getAllByRole('button', { name: /Send test alert/ })
    expect(buttons).toHaveLength(1)
    expect(screen.getByText(/then send a test alert/)).toBeInTheDocument()
    await userEvent.click(buttons[0])
    expect(send).toHaveBeenCalledTimes(1)
  })

  it('says how often an unopened critical alert was sent again', () => {
    admin = true
    alerts = [
      { ...alert(1, false), resends: 2 },
      { ...alert(2, false), resends: 1 },
      alert(3, true),
    ]
    setup()
    expect(screen.getByText('sent again 2 times, not opened')).toBeInTheDocument()
    expect(screen.getByText('sent again once, not opened')).toBeInTheDocument()
    expect(screen.getAllByText(/sent again/)).toHaveLength(2)
  })

  it('hides it from non-admins', () => {
    admin = false
    alerts = []
    setup()
    expect(screen.queryByRole('button', { name: /Send test alert/ })).toBeNull()
    expect(screen.queryByRole('link', { name: 'Integrations' })).toBeNull()
    expect(screen.queryByTestId('reminder-switch')).toBeNull()
    expect(screen.queryByTestId('test-alert-switch')).toBeNull()
  })

  it('gives admins a second sidebar, with the unseen count on the feed', async () => {
    admin = true
    alerts = [alert(1, false)]
    setup('/alerts?unseen=1')
    const nav = within(screen.getByRole('navigation', { name: 'Alerts' }))
    const entries = nav.getAllByRole('button')
    expect(entries.map((b) => b.textContent?.trim())).toEqual([
      'Alerts 3',
      'What to alert on',
      'Message text',
    ])
    expect(entries[0]).toHaveAccessibleName('Alerts 3 unseen')
    expect(entries[0]).toHaveAttribute('aria-current', 'page')
    expect(screen.getByText('Alert 1')).toBeInTheDocument()
    expect(screen.queryByText('Alert topics')).toBeNull()
    await userEvent.click(entries[2])
    expect(screen.getByTestId('where')).toHaveTextContent('?unseen=1&tab=texts')
    expect(screen.getByText('Message texts')).toBeInTheDocument()
    expect(screen.queryByText('Alert 1')).toBeNull()
    // The feed's button belongs to the feed.
    expect(screen.queryByRole('button', { name: /Mark all seen/ })).toBeNull()
    await userEvent.click(entries[0])
    expect(screen.getByTestId('where')).toHaveTextContent(/^\?unseen=1$/)
  })

  it('gives a member the feed with no second sidebar', () => {
    admin = false
    alerts = [alert(1, false)]
    setup('/alerts?tab=topics')
    expect(screen.queryByRole('navigation', { name: 'Alerts' })).toBeNull()
    expect(screen.getByText('Alert 1')).toBeInTheDocument()
    expect(screen.queryByText('Alert topics')).toBeNull()
  })

  it('puts the reminder switch and the test alert timer, off, first on What to alert on', () => {
    admin = true
    alerts = []
    setup()
    expect(screen.queryByTestId('reminder-switch')).toBeNull()
    cleanup()
    setup('/alerts?tab=topics')
    const box = screen.getByLabelText("Remind me about critical issues I haven't fixed")
    expect(box).not.toBeChecked()
    const timer = screen.getByLabelText('Send a test alert every')
    expect(timer).not.toBeChecked()
    expect(box.compareDocumentPosition(timer) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    const channels = screen.getByText('Channel line')
    expect(timer.compareDocumentPosition(channels) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('has no test alert timer while no channel would get a test', () => {
    admin = true
    testChannels = []
    alerts = []
    setup('/alerts?tab=topics')
    expect(screen.queryByTestId('test-alert-switch')).toBeNull()
    testChannels = ['ntfy']
  })

  it('has an Integrations button that opens the pop-up on the alert channels', async () => {
    admin = true
    alerts = [alert(1, false)]
    setup('/alerts?unseen=1')
    const integrations = screen.getByRole('link', { name: 'Integrations' })
    await userEvent.click(integrations)
    expect(screen.getByTestId('where')).toHaveTextContent('?unseen=1&integrations=channels')
  })

  it('sends the empty state’s Set up delivery to the alert channels too', () => {
    admin = true
    alerts = []
    setup()
    expect(screen.getByRole('link', { name: 'Set up delivery' })).toHaveAttribute(
      'href',
      '/alerts?integrations=channels',
    )
  })

  it('marks the ticked alerts seen', async () => {
    alerts = [alert(1, false), alert(2, false), alert(3, true)]
    const user = userEvent.setup()
    setup()
    const bar = screen.getByRole('toolbar', { name: 'Bulk actions for alerts' })
    await user.click(screen.getByRole('checkbox', { name: 'Select Alert 1' }))
    await user.click(screen.getByRole('checkbox', { name: 'Select Alert 3' }))
    expect(within(bar).getByText('2 selected')).toBeInTheDocument()
    await user.click(within(bar).getByRole('button', { name: /Mark seen/ }))
    expect(markMany.mock.calls.at(-1)![0]).toEqual([1, 3])
  })

  it('keeps the filters in the URL and sends them to the API', async () => {
    alerts = [alert(1, false)]
    const user = userEvent.setup()
    setup('/alerts?kind=new_leak&unseen=1')
    expect(screen.getByRole('combobox', { name: 'Kind' })).toHaveAttribute('data-value', 'new_leak')
    expect(screen.getByRole('checkbox', { name: 'Unseen only' })).toBeChecked()
    expect(lastQuery).toEqual({ kind: ['new_leak'], app_id: undefined, unseen: true })

    await pickOption(user, screen.getByRole('combobox', { name: 'App' }), 'Shop')
    expect(screen.getByTestId('where')).toHaveTextContent('kind=new_leak&app=1&unseen=1')
    expect(lastQuery).toEqual({ kind: ['new_leak'], app_id: 1, unseen: true })

    await user.click(screen.getByRole('button', { name: /Mark all seen/ }))
    expect(markAll.mock.calls[0][0]).toEqual({ kind: ['new_leak'], app_id: 1, unseen: true })

    await user.click(screen.getAllByRole('button', { name: /Clear filters/ })[0])
    expect(screen.getByTestId('where')).toHaveTextContent(/^$/)
  })

  it('says when no alert matches the filters', () => {
    alerts = []
    setup('/alerts?unseen=1')
    expect(screen.getByRole('heading', { name: 'No alerts match' })).toBeInTheDocument()
  })

  it('shows how often a repeated alert fired, as one row', () => {
    alerts = [
      { ...alert(1, false), repeats: 6, last_seen_at: '2026-10-17T10:00:00Z' },
      { ...alert(2, false), repeats: 1 },
    ]
    setup()
    expect(screen.getByText(/6 times, last/)).toBeInTheDocument()
    expect(screen.getAllByText(/times, last/)).toHaveLength(1)
  })

  it('Load more fetches the next page', async () => {
    alerts = [alert(1, false)]
    more = true
    setup()
    await userEvent.click(screen.getByRole('button', { name: 'Load more' }))
    expect(fetchNextPage).toHaveBeenCalled()
    more = false
  })
})
