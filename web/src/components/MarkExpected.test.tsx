// Tests for "Mark as expected": the icon button on an issue row and a report row, shown on hover and
// on keyboard focus in a reserved column so nothing moves, never hidden from touch, the row leaving
// at once with an Undo toast, a refused mark putting the row back, Bring back on an expected row,
// and server and Cloud results.
// Uses: vitest, @testing-library/react, IssueRow, report/FindingRow, ResultRow. Used by: `pnpm test`.
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { toast } from 'sonner'
import type { Row } from '@/api/report'
import type { Finding } from '@/api/types'
import { IssueRow } from '@/components/IssueRow'
import { ExpectedResults, ResultRow } from '@/components/ResultRow'
import { FindingRow } from '@/components/report/FindingRow'
import { ReportStateProvider } from '@/components/report/state'

const post = vi.fn()

vi.mock('@/api/client', async (orig) => ({
  ...(await orig<typeof import('@/api/client')>()),
  api: { POST: (...args: unknown[]) => post(...args) },
  call: (p: Promise<unknown>) => p,
}))

vi.mock('sonner', () => ({
  toast: Object.assign(vi.fn(), { success: vi.fn(), error: vi.fn() }),
}))

// FindingRow's body isn't rendered while closed, so its hooks never run here.
vi.mock('@/api/hooks', () => ({ useRefreshAll: () => vi.fn() }))

const issue = (over: Partial<Finding> = {}) =>
  ({
    id: 7,
    app_id: 1,
    title: 'Missing CSP',
    location: 'https://shop.test/',
    severity: 'critical',
    status: 'open',
    source: 'headers',
    manual_fixed: false,
    evidence: {},
    first_seen: '2026-10-01T00:00:00Z',
    ...over,
  }) as unknown as Finding

const showIssue = (over: Partial<Finding> = {}) =>
  render(
    <MemoryRouter>
      <IssueRow issue={issue(over)} />
    </MemoryRouter>,
  )

const mark = () => screen.getByRole('button', { name: 'Mark as expected' })

/** The action of the last success toast. */
const undo = () => {
  const options = vi.mocked(toast.success).mock.lastCall?.[1] as {
    action: { label: string; onClick: () => void }
  }
  return options.action
}

beforeEach(() => {
  post.mockReset()
  post.mockResolvedValue({ action: 'expect', changed: 1, skipped: [], scan_ids: [] })
  vi.mocked(toast.success).mockReset()
  vi.mocked(toast.error).mockReset()
})

describe('Mark as expected on an issue row', () => {
  it('shows on hover and on keyboard focus, and stays shown without a hover', () => {
    showIssue()
    const look = mark().className.split(' ')
    expect(look).toContain('opacity-0')
    expect(look).toContain('group-hover/row:opacity-100')
    expect(look).toContain('group-focus-within/row:opacity-100')
    expect(look).toContain('focus-visible:opacity-100')
    expect(look).toContain('[@media(hover:none)]:opacity-100')
    expect(mark().closest('.group\\/row')).not.toBeNull()
  })

  it('is an icon alone, larger than text, in a column the row keeps for it', () => {
    showIssue()
    expect(mark()).toHaveTextContent('')
    expect(mark()).toHaveClass('size-9')
    // Only its opacity changes: the column has its width whether or not the button shows.
    const slot = mark().closest('.group\\/row > span:last-child')
    expect(slot).toHaveClass('w-11', 'shrink-0')
    expect(mark().className).not.toMatch(/max-w/)
  })

  it('can be reached and pressed by keyboard', async () => {
    const user = userEvent.setup()
    showIssue()
    await user.tab() // the issue's line
    await user.tab()
    expect(mark()).toHaveFocus()
    await user.keyboard('{Enter}')
    await waitFor(() => expect(post).toHaveBeenCalled())
    expect(post.mock.calls[0][1].body).toMatchObject({ action: 'expect', ids: [7] })
  })

  it('says what it does when focused', async () => {
    const user = userEvent.setup()
    showIssue()
    await user.tab()
    await user.tab()
    const tip = await screen.findByRole('tooltip')
    expect(tip).toHaveTextContent(/this is fine for us, stop flagging it/)
    expect(tip).toHaveTextContent(/open lists, scores and alerts/)
  })

  it('takes the row away at once and Undo brings it back', async () => {
    const user = userEvent.setup()
    showIssue()
    await user.click(mark())
    expect(screen.queryByText('Missing CSP')).toBeNull()
    await waitFor(() => expect(toast.success).toHaveBeenCalled())
    expect(undo().label).toBe('Undo')

    post.mockClear()
    undo().onClick()
    await waitFor(() => expect(screen.getByText('Missing CSP')).toBeInTheDocument())
    expect(post.mock.calls[0][1].body).toMatchObject({ action: 'reopen', ids: [7] })
  })

  it('puts the row back when the server refuses', async () => {
    const user = userEvent.setup()
    post.mockResolvedValue({
      action: 'expect',
      changed: 0,
      skipped: [{ id: 7, reason: 'uptime issues close by themselves' }],
      scan_ids: [],
    })
    showIssue()
    await user.click(mark())
    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith('uptime issues close by themselves'),
    )
    expect(screen.getByText('Missing CSP')).toBeInTheDocument()
  })

  it('is only there for open issues, and never for uptime', () => {
    const { unmount } = showIssue({ status: 'fixed' })
    expect(screen.queryByRole('button', { name: 'Mark as expected' })).toBeNull()
    unmount()
    showIssue({ source: 'uptime' })
    expect(screen.queryByRole('button', { name: 'Mark as expected' })).toBeNull()
  })

  it('offers Bring back on an expected issue', async () => {
    const user = userEvent.setup()
    showIssue({ status: 'expected' })
    await user.click(screen.getByRole('button', { name: 'Bring back' }))
    await waitFor(() => expect(post).toHaveBeenCalled())
    expect(post.mock.calls[0][1].body).toMatchObject({ action: 'reopen', ids: [7] })
    expect(screen.queryByText('Missing CSP')).toBeNull()
  })
})

describe('Mark as expected on a report row', () => {
  const row = {
    id: 7,
    key: 'SF-SEC-106',
    code: 'SF-SEC-106',
    severity: 'medium',
    status: 'open',
    title: 'No nosniff',
    where: 'https://shop.test/ · 2 places',
    finding_ids: [7, 8],
    also_ids: [9],
  } as unknown as Row

  const show = () =>
    render(
      <MemoryRouter>
        <ReportStateProvider>
          <FindingRow row={row} />
        </ReportStateProvider>
      </MemoryRouter>,
    )

  it('marks every finding in the row, the merged repeats too', async () => {
    const user = userEvent.setup()
    show()
    await user.click(mark())
    expect(screen.queryByText('No nosniff')).toBeNull()
    await waitFor(() => expect(post).toHaveBeenCalled())
    expect(post.mock.calls[0][1].body).toMatchObject({ action: 'expect', ids: [7, 8, 9] })
  })

  it('does not open the row', async () => {
    const user = userEvent.setup()
    post.mockRejectedValue(new Error('nope'))
    show()
    await user.click(mark())
    await waitFor(() => expect(toast.error).toHaveBeenCalled())
    expect(screen.getByRole('button', { name: /No nosniff/ })).toHaveAttribute(
      'aria-expanded',
      'false',
    )
  })
})

describe('Server and Cloud results', () => {
  const item = {
    check_id: 'server.ssh_password',
    severity: 'medium' as const,
    title: 'SSH takes passwords',
    location: '22',
    fix: 'Use keys.',
  }

  it('marks by scope, check and location, with Undo', async () => {
    const user = userEvent.setup()
    post.mockResolvedValue({ expected: true })
    render(<ResultRow scope="server:3" item={item} />)
    await user.click(mark())
    expect(screen.queryByText('SSH takes passwords')).toBeNull()
    await waitFor(() => expect(toast.success).toHaveBeenCalled())
    expect(post.mock.calls[0][1].body).toEqual({
      scope: 'server:3',
      check_id: 'server.ssh_password',
      location: '22',
      expected: true,
    })
    post.mockClear()
    undo().onClick()
    await waitFor(() => expect(screen.getByText('SSH takes passwords')).toBeInTheDocument())
    expect(post.mock.calls[0][1].body).toMatchObject({ expected: false })
  })

  it('lists what is marked and brings one back', async () => {
    const user = userEvent.setup()
    post.mockResolvedValue({ expected: false })
    render(<ExpectedResults scope="cloud:hetzner" items={[item]} />)
    expect(screen.getByText('Marked as expected (1)')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Bring back' }))
    await waitFor(() => expect(post).toHaveBeenCalled())
    expect(post.mock.calls[0][1].body).toMatchObject({ scope: 'cloud:hetzner', expected: false })
  })

  it('lists nothing when nothing is marked', () => {
    const { container } = render(<ExpectedResults scope="cloud:hetzner" items={[]} />)
    expect(container).toBeEmptyDOMElement()
  })
})
