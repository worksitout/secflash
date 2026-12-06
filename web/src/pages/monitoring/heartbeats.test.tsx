// Tests for the Heartbeats page: each row's state (with why it is down), last ping, next expected
// and timing; the empty state; an admin making one (the body sent, then the ping address shown
// once with its examples, and the docs line when other machines can't reach it); a member with no
// Add button and no row menu; and the words and examples on their own.
// Uses: vitest, @testing-library/react, react-router, HeartbeatsPage, heartbeatText,
// AdminOnly (RoleContext), lib/monitorScope. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { Heartbeat } from '@/api/hooks-heartbeats'
import { RoleContext } from '@/components/AdminOnly'
import { MonitorScopeContext, type MonitorScopeState } from '@/lib/monitorScope'
import { HeartbeatsPage } from './HeartbeatsPage'
import { examples, schedule, span, split } from './heartbeatText'

const create = vi.fn()
let rows: Heartbeat[] = []
let reachable = true

vi.mock('@/api/hooks-heartbeats', () => ({
  useHeartbeats: () => ({
    data: { ping_base: 'https://sf.example/api/hb/', reachable, heartbeats: rows },
    isLoading: false,
  }),
  useCreateHeartbeat: () => ({ mutate: create, isPending: false }),
  useSaveHeartbeat: () => ({ mutate: vi.fn(), isPending: false }),
  useNewPingAddress: () => ({ mutate: vi.fn(), isPending: false }),
  useDeleteHeartbeat: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock('@/api/hooks-servers', () => ({
  useServers: () => ({ data: [{ id: 4, name: 'harbor-prod-1' }] }),
}))
vi.mock('./sources', () => ({
  useMonitorSources: () => ({ ready: true, projects: [], apps: [], repos: [], servers: [] }),
}))

const inMinutes = (n: number) => new Date(Date.now() + n * 60_000).toISOString()

function beat(over: Partial<Heartbeat>): Heartbeat {
  return {
    id: 1,
    name: 'Nightly backup',
    project_id: 7,
    project_name: 'Storefront',
    app_id: null,
    app_name: '',
    server_id: null,
    server_name: '',
    every_minutes: 1440,
    grace_minutes: 60,
    paused: false,
    state: 'up',
    reason: '',
    due_at: inMinutes(120),
    down_at: inMinutes(180),
    last_ping_at: inMinutes(-30),
    last_start_at: null,
    last_fail_at: null,
    last_duration_s: null,
    pings: 3,
    created_at: inMinutes(-9000),
    ...over,
  }
}

const SCOPE: MonitorScopeState = {
  projectId: 7,
  appId: null,
  projects: [{ id: 7, name: 'Storefront' }],
  apps: [{ id: 1, name: 'Harbor Shop', project_id: 7 }],
  projectName: 'Storefront',
  appName: '',
  pick: () => {},
}

function open(admin = true) {
  return render(
    <MemoryRouter initialEntries={['/monitoring/heartbeats']}>
      <RoleContext.Provider value={admin}>
        <MonitorScopeContext.Provider value={SCOPE}>
          <HeartbeatsPage />
        </MonitorScopeContext.Provider>
      </RoleContext.Provider>
    </MemoryRouter>,
  )
}

beforeEach(() => {
  create.mockReset()
  reachable = true
  rows = [
    beat({ id: 1, server_id: 4, server_name: 'harbor-prod-1' }),
    beat({
      id: 2,
      name: 'Order export',
      state: 'down',
      reason: 'failed',
      app_id: 1,
      app_name: 'Harbor Shop',
      every_minutes: 15,
      grace_minutes: 10,
    }),
    beat({ id: 3, name: 'Image worker', state: 'late', due_at: inMinutes(-2) }),
    beat({ id: 4, name: 'Log cleanup', state: 'paused', paused: true }),
    beat({ id: 5, name: 'Sitemap', state: 'new', last_ping_at: null, due_at: null }),
  ]
})

test('each row says its state, last ping, next expected and timing', () => {
  open()
  const up = screen.getByTestId('heartbeat-1')
  expect(within(up).getByText('Up')).toBeInTheDocument()
  expect(within(up).getByText('harbor-prod-1')).toBeInTheDocument()
  expect(within(up).getByText('Every 1 day, 1 hour grace')).toBeInTheDocument()
  expect(within(up).getByText(/30 minutes ago/)).toBeInTheDocument()
  expect(within(up).getByText(/in (about )?2 hours/)).toBeInTheDocument()

  const down = screen.getByTestId('heartbeat-2')
  expect(within(down).getByText('Down')).toBeInTheDocument()
  expect(within(down).getByText('reported a failure')).toBeInTheDocument()
  expect(within(down).getByText('Harbor Shop')).toBeInTheDocument()
  expect(within(down).getByText('Every 15 minutes, 10 minutes grace')).toBeInTheDocument()

  expect(within(screen.getByTestId('heartbeat-3')).getByText('Overdue')).toBeInTheDocument()
  expect(within(screen.getByTestId('heartbeat-4')).getByText('Paused')).toBeInTheDocument()
  const fresh = screen.getByTestId('heartbeat-5')
  expect(within(fresh).getByText('No ping yet')).toBeInTheDocument()
  expect(within(fresh).getByText('never')).toBeInTheDocument()
})

test('nothing yet: the empty state with the Add button', () => {
  rows = []
  open()
  expect(screen.getByText('No heartbeats yet')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: /Add heartbeat/ })).toBeInTheDocument()
})

test('an admin makes one and sees its ping address once, with examples', async () => {
  reachable = false
  const user = userEvent.setup()
  open()
  await user.click(screen.getByRole('button', { name: /Add heartbeat/ }))
  await user.type(screen.getByLabelText('Name'), 'Nightly backup')
  await user.click(screen.getByRole('button', { name: 'Create heartbeat' }))
  expect(create).toHaveBeenCalledTimes(1)
  const [body, opts] = create.mock.calls[0]
  expect(body).toEqual({
    name: 'Nightly backup',
    project_id: 7,
    app_id: null,
    server_id: null,
    every_minutes: 1440,
    grace_minutes: 60,
    paused: false,
  })
  const url = 'https://localhost:3007/api/hb/hb_abc'
  opts.onSuccess({ heartbeat: beat({ name: 'Nightly backup' }), ping_url: url, reachable: false })
  expect(await screen.findByTestId('ping-url')).toHaveTextContent(url)
  expect(
    screen.getByText(/backup\.sh && curl .* https:\/\/localhost:3007\/api\/hb\/hb_abc/),
  ).toBeInTheDocument()
  const note = screen.getByTestId('reach-note')
  expect(within(note).getByRole('link')).toHaveAttribute('href', '/docs/install#address')
  await user.click(screen.getByRole('tab', { name: 'GitHub Actions' }))
  expect(screen.getByText(/secrets\.SECFLASH_HEARTBEAT_URL/)).toBeInTheDocument()
})

test('a reachable address gets no docs line', async () => {
  const user = userEvent.setup()
  open()
  await user.click(screen.getByRole('button', { name: /Add heartbeat/ }))
  await user.type(screen.getByLabelText('Name'), 'Job')
  await user.click(screen.getByRole('button', { name: 'Create heartbeat' }))
  const url = 'https://sf.example/api/hb/hb_abc'
  create.mock.calls[0][1].onSuccess({ heartbeat: beat({}), ping_url: url, reachable: true })
  expect(await screen.findByTestId('ping-url')).toHaveTextContent(url)
  expect(screen.queryByTestId('reach-note')).toBeNull()
})

test('a member reads: no Add button and no row menu', () => {
  open(false)
  expect(screen.getByTestId('heartbeat-1')).toBeInTheDocument()
  expect(screen.queryByRole('button', { name: /Add heartbeat/ })).toBeNull()
  expect(screen.queryByRole('button', { name: /Actions for/ })).toBeNull()
})

test('the words and the examples', () => {
  expect(span(1)).toBe('1 minute')
  expect(span(90)).toBe('90 minutes')
  expect(span(120)).toBe('2 hours')
  expect(span(10080)).toBe('7 days')
  expect(split(1440)).toEqual({ amount: 1, unit: 'days' })
  expect(split(45)).toEqual({ amount: 45, unit: 'minutes' })
  expect(schedule({ every_minutes: 60, grace_minutes: 5 })).toBe('Every 1 hour, 5 minutes grace')
  const list = examples('https://sf.example/api/hb/hb_x')
  expect(list.map((e) => e.id)).toEqual(['cron', 'systemd', 'actions'])
  expect(list[0].code).toContain('https://sf.example/api/hb/hb_x/fail')
  expect(list[1].code).toContain('Type=oneshot')
  expect(list[1].code).toContain('ExecStartPost=/usr/bin/curl')
  expect(list[2].code).not.toContain('hb_x') // the address stays in a repository secret
})
