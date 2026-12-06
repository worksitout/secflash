// Tests for Settings → Logs: the type, who, person and app filters and the search live in the URL
// and reach the API (app_id and user_id included), Clear filters empties them, each entry names
// its person, and Load more asks for the next page.
// Uses: vitest, @testing-library/react, react-router MemoryRouter, LogsTab. Used by: `pnpm test`.
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router'
import { LogsTab, readLogFilters, writeLogFilters } from './LogsTab'
import { pickOption } from '@/test/select'

let lastQuery: Record<string, unknown> = {}
let more = false
const fetchNextPage = vi.fn()
const events = [
  {
    id: 1,
    at: '2026-10-17T08:00:00Z',
    app_id: 2,
    kind: 'scan_started',
    message: 'Scan of Blog',
    actor: 'mcp',
    user_id: 4,
    user_name: 'Dev',
  },
]

vi.mock('@/api/hooks', () => ({
  useApps: () => ({ data: [{ id: 2, name: 'Blog' }] }),
  usePeople: () => ({ data: [{ id: 4, name: 'Dev' }] }),
  useActivity: (q: Record<string, unknown>) => {
    lastQuery = q
    return {
      isLoading: false,
      data: { pages: [events] },
      hasNextPage: more,
      isFetchingNextPage: false,
      fetchNextPage,
    }
  },
}))

function Where() {
  return <div data-testid="where">{useLocation().search}</div>
}

function setup(url = '/settings/logs') {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <LogsTab />
      <Where />
    </MemoryRouter>,
  )
}

describe('logs', () => {
  it('reads the filters from the URL and sends them, app included', () => {
    setup('/settings/logs?type=scans&who=mcp&person=4&app=2&q=zap')
    expect(screen.getByRole('combobox', { name: 'App' })).toHaveAttribute('data-value', '2')
    expect(screen.getByRole('combobox', { name: 'Person' })).toHaveAttribute('data-value', '4')
    expect(screen.getAllByText('Dev').length).toBeGreaterThan(1) // filter + entry
    expect(screen.getByRole('searchbox', { name: 'Search logs' })).toHaveValue('zap')
    expect(lastQuery).toEqual({
      kinds: ['scan_started', 'recheck_started'],
      actor: 'mcp',
      user_id: 4,
      app_id: 2,
      q: 'zap',
    })
  })

  it('writes picks and the search to the URL, and clears them', async () => {
    const user = userEvent.setup()
    setup()
    await pickOption(user, screen.getByRole('combobox', { name: 'App' }), 'Blog')
    expect(screen.getByTestId('where')).toHaveTextContent('?app=2')
    await user.type(screen.getByRole('searchbox', { name: 'Search logs' }), 'down')
    await waitFor(() => expect(screen.getByTestId('where')).toHaveTextContent('app=2&q=down'))
    expect(lastQuery).toMatchObject({ app_id: 2, q: 'down' })
    await user.click(screen.getByRole('button', { name: /Clear filters/ }))
    expect(screen.getByTestId('where')).toHaveTextContent(/^$/)
  })

  it('Load more asks for the next page', async () => {
    more = true
    setup()
    await userEvent.click(screen.getByRole('button', { name: 'Load more' }))
    expect(fetchNextPage).toHaveBeenCalled()
    more = false
  })

  it('round-trips the filters and drops a bad app id', () => {
    const f = { type: 'issues', who: 'user', person: '4', app: '3', q: ' leak ' }
    expect(writeLogFilters(f).toString()).toBe('type=issues&who=user&person=4&app=3&q=leak')
    expect(readLogFilters(new URLSearchParams('app=abc')).app).toBe('')
    expect(readLogFilters(new URLSearchParams('person=x')).person).toBe('')
  })
})
