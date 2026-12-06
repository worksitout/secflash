// Tests that a Cloud check's result shows without a reload. Run check only queues a job, so right
// after the click the API still answers with the old row: the page has to keep reading until that
// provider's checked_at moves, and stop at a time limit if it never does. The account's card is
// open (?part=accounts&account=hetzner).
// Uses: vitest, @testing-library/react, @tanstack/react-query, sonner, the real hooks-cloud over a
// fake src/api/client, CloudPage. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { toast } from 'sonner'
import { CloudPage } from './CloudPage'
import { overviewOf } from './overviewFixture'

const GET = vi.fn()
const POST = vi.fn()

vi.mock('@/api/client', async (original) => ({
  ...(await original<typeof import('@/api/client')>()),
  api: { GET: (...args: unknown[]) => GET(...args), POST: (...args: unknown[]) => POST(...args) },
  call: async (p: Promise<{ data: unknown }>) => (await p).data,
}))

const OLD = '2026-11-06T10:00:00Z'
const NEW = '2026-11-07T09:00:00Z'
const finding = {
  check_id: 'cloud.hetzner.no_firewall.box',
  severity: 'medium',
  title: 'Server box has no Hetzner firewall',
  location: 'hetzner:box',
}
const row = (over: Record<string, unknown> = {}) => ({
  provider: 'hetzner',
  name: 'Hetzner Cloud',
  connected: true,
  status: 'done',
  error: '',
  checked_at: OLD,
  findings: [],
  ...over,
})

let server = row()
// Reads of the hosting accounts: the page's other reads (its groups, the repos) aren't the poll.
const reads = () => GET.mock.calls.filter(([path]) => path === '/api/cloud').length
const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms))

async function open() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/cloud?part=accounts&account=hetzner']}>
        <CloudPage />
      </MemoryRouter>
    </QueryClientProvider>,
  )
  await pass(0)
}

async function runCheck() {
  fireEvent.click(screen.getByRole('button', { name: 'Run check' }))
  await pass(0)
}

beforeEach(() => {
  vi.useFakeTimers()
  server = row()
  GET.mockReset()
  POST.mockReset()
  GET.mockImplementation(async (path: string) => ({
    data:
      path === '/api/cloud' ? [server] : path === '/api/cloud/overview' ? overviewOf([server]) : [],
  }))
  POST.mockResolvedValue({ data: { queued: true } })
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('Run check on the Cloud page', () => {
  it('does not poll before anyone clicks', async () => {
    await open()
    const before = reads()
    await pass(60_000)
    expect(reads()).toBe(before)
  })

  it('keeps reading after the click, though the API still shows the old status', async () => {
    await open()
    await runCheck()
    const before = reads()
    await pass(9000)
    expect(reads()).toBeGreaterThan(before)
    expect(screen.getByRole('button', { name: /Checking/ })).toBeDisabled()
  })

  it('shows the result once checked_at moves, then stops reading', async () => {
    await open()
    await runCheck()
    await pass(3100)
    server = row({ checked_at: NEW, findings: [finding] })
    await pass(3100)
    expect(screen.getByText(finding.title)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Run check' })).toBeEnabled()
    const after = reads()
    await pass(60_000)
    expect(reads()).toBe(after)
  })

  it('shows a failed check the same way', async () => {
    await open()
    await runCheck()
    server = row({ checked_at: NEW, status: 'failed', error: 'The service refused the token' })
    await pass(3100)
    expect(screen.getByText(/The service refused the token/)).toBeInTheDocument()
  })

  it('gives up at the time limit and says so', async () => {
    const info = vi.spyOn(toast, 'info')
    await open()
    await runCheck()
    await pass(5 * 60_000)
    expect(info).toHaveBeenCalledWith(expect.stringContaining('Hetzner Cloud'))
    expect(screen.getByRole('button', { name: 'Run check' })).toBeEnabled()
    const after = reads()
    await pass(60_000)
    expect(reads()).toBe(after)
  })

  it('waits for nothing when the check could not start', async () => {
    POST.mockRejectedValue({ detail: 'Connect Hetzner Cloud first.' })
    await open()
    await runCheck()
    expect(screen.getByRole('button', { name: 'Run check' })).toBeEnabled()
    const before = reads()
    await pass(30_000)
    expect(reads()).toBe(before)
  })
})
