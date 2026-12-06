// Tests for the Issues page: filters (OWASP category and confidence levels too) and sort in the
// URL, the confidence bars on each row, counts per severity from the API, Load
// more up to the API's total, ticking rows (or all shown) for bulk actions with one reason for
// Ignore, the "Marked fixed by you" label, the "GitHub #12" link, and an error with Retry when the
// list can't load.
// Uses: vitest, @testing-library/react, react-router MemoryRouter, IssuesPage, lib/issueFilters.
// Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router'
import { issuesFromApp, readFilters, writeFilters } from '@/lib/issueFilters'
import IssuesPage from './IssuesPage'
import { optionTexts, pickOption } from '@/test/select'

const issue = (id: number, severity: string, extra: Record<string, unknown> = {}) => ({
  id,
  app_id: 1,
  app_name: 'Shop',
  title: `Issue ${severity} ${id}`,
  location: 'https://shop.test/',
  severity,
  status: 'open',
  source: 'headers',
  manual_fixed: false,
  first_seen: '2026-10-01T00:00:00Z',
  ...extra,
})
const ALL = [issue(1, 'critical'), issue(2, 'medium'), issue(3, 'medium')]

let lastQuery: {
  app_id?: number
  severity?: string[]
  sort?: string
  within_hours?: number
  owasp?: string[]
  status?: string[]
  assignee?: string
  confidence?: string[]
} = {}
let total = 3
const fetchNextPage = vi.fn()
const bulk = vi.fn()
const refetch = vi.fn()
let failing = false
vi.mock('@/api/hooks', () => ({ useApps: () => ({ data: [{ id: 1, name: 'Shop' }] }) }))
vi.mock('@/api/hooks-team', () => ({
  usePeople: () => ({
    data: [
      { id: 1, name: 'Alex' },
      { id: 2, name: 'Sam' },
    ],
  }),
  useAssign: () => ({ mutate: vi.fn(), isPending: false }),
}))
vi.mock('@/api/hooks-issues', () => ({
  useIssuePages: (q: typeof lastQuery) => {
    lastQuery = q
    if (failing) return { isLoading: false, isError: true, error: new TypeError('Failed'), refetch }
    const items = q.severity ? ALL.filter((i) => q.severity?.includes(i.severity)) : ALL
    return {
      isLoading: false,
      data: { pages: [{ items, total, by_severity: { critical: 1, medium: 2 } }] },
      hasNextPage: total > items.length,
      isFetchingNextPage: false,
      fetchNextPage,
    }
  },
  useBulkIssues: () => ({ mutate: bulk, isPending: false }),
}))

function Where() {
  const l = useLocation()
  return <div data-testid="where">{l.search}</div>
}

function show(url = '/issues') {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <IssuesPage />
      <Where />
    </MemoryRouter>,
  )
}

describe('Issues page', () => {
  beforeEach(() => {
    total = 3
    bulk.mockReset()
  })

  it('filters by Expected and keeps it in the URL', async () => {
    const user = userEvent.setup()
    show()
    await pickOption(user, screen.getByRole('combobox', { name: 'Status' }), 'expected')
    expect(screen.getByTestId('where')).toHaveTextContent('status=expected')
    expect(lastQuery).toMatchObject({ status: ['expected'] })
  })

  it('filters by who works the issue (Mine, Unassigned, a person) and keeps it in the URL', async () => {
    const user = userEvent.setup()
    show()
    const who = screen.getByRole('combobox', { name: 'Assigned to' })
    await pickOption(user, who, 'me')
    expect(screen.getByTestId('where')).toHaveTextContent('assignee=me')
    expect(lastQuery).toMatchObject({ assignee: 'me' })
    await pickOption(user, who, 'none')
    expect(lastQuery).toMatchObject({ assignee: 'none' })
    await pickOption(user, who, '2')
    expect(lastQuery).toMatchObject({ assignee: '2' })
    await pickOption(user, who, '')
    expect(lastQuery.assignee).toBeUndefined()
    expect(screen.getByTestId('where')).toHaveTextContent('')
  })

  it('reads and writes the query string, leaving defaults out', () => {
    const f = readFilters(new URLSearchParams('severity=critical&app=2&q=csp&sort=bogus'))
    expect(f).toMatchObject({ severity: 'critical', app: '2', q: 'csp', status: 'open' })
    expect(f.sort).toBe('worst')
    expect(writeFilters(f).toString()).toBe('severity=critical&app=2&q=csp')
    expect(writeFilters(readFilters(new URLSearchParams())).toString()).toBe('')
  })

  it('keeps the time window in the URL and sends it as within_hours', async () => {
    show()
    await pickOption(userEvent, screen.getByLabelText('Found'), '30d')
    expect(screen.getByTestId('where')).toHaveTextContent('?time=30d')
    expect(lastQuery).toMatchObject({ within_hours: 720 })
  })

  it('filters by OWASP category, kept in the URL and sent to the API', async () => {
    show()
    const pick = screen.getByLabelText('OWASP')
    expect(await optionTexts(userEvent, pick)).toHaveLength(11) // any, then A01 to A10
    await userEvent.keyboard('{Escape}')
    await pickOption(userEvent, pick, 'A05')
    expect(screen.getByTestId('where')).toHaveTextContent('?owasp=A05')
    expect(lastQuery).toMatchObject({ owasp: ['A05'] })
    expect(readFilters(new URLSearchParams('owasp=a03')).owasp).toBe('A03')
    expect(readFilters(new URLSearchParams('owasp=A11')).owasp).toBe('') // not a category
    await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(screen.getByTestId('where')).toHaveTextContent(/^$/)
  })

  it('sends the severity to the API and counts from its totals', async () => {
    show('/issues?severity=medium')
    expect(lastQuery.severity).toEqual(['medium'])
    expect(screen.queryByText('Issue critical 1')).toBeNull()
    expect(screen.getByRole('button', { name: /^Critical/ })).toHaveTextContent('1')
    // The confidence chips have an All of their own, so ask the severity group.
    const severity = within(screen.getByRole('group', { name: 'Severity' }))
    expect(severity.getByRole('button', { name: /^All/ })).toHaveTextContent('3')

    await userEvent.click(screen.getByRole('button', { name: /^Critical/ }))
    expect(screen.getByTestId('where')).toHaveTextContent('?severity=critical')
    expect(screen.getByText('Issue critical 1')).toBeInTheDocument()
  })

  it('sorts from the URL; Clear filters keeps the sort', async () => {
    show('/issues?severity=medium')
    await pickOption(userEvent, screen.getByLabelText('Sort'), 'newest')
    expect(screen.getByTestId('where')).toHaveTextContent('?severity=medium&sort=newest')
    expect(lastQuery.sort).toBe('newest')
    await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(screen.getByTestId('where')).toHaveTextContent('?sort=newest')
  })

  it('opened from an app: the way back, no App filter, and Clear keeps the app', async () => {
    show('/issues?app=1&severity=critical&from=app')
    const crumbs = screen.getByRole('navigation', { name: 'Breadcrumb' })
    expect(within(crumbs).getByRole('link', { name: 'Shop' })).toHaveAttribute(
      'href',
      '/apps/1/overview',
    )
    expect(within(crumbs).getByText('Issues')).toBeInTheDocument()
    expect(within(crumbs).getByRole('link', { name: 'Overview' })).toHaveAttribute(
      'href',
      '/apps/1/overview',
    )
    expect(screen.queryByLabelText('App')).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: /^Medium/ }))
    expect(screen.getByTestId('where')).toHaveTextContent('?severity=medium&app=1&from=app')
    await userEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(screen.getByTestId('where')).toHaveTextContent('?app=1&from=app')
  })

  it('drops an app that does not exist, so a stale link cannot empty the list', () => {
    show('/issues?app=999')
    expect(screen.getByRole('combobox', { name: 'App' })).toHaveAttribute('data-value', '')
    expect(lastQuery).toMatchObject({ app_id: undefined })
  })

  it('keeps an app it knows', () => {
    show('/issues?app=1')
    expect(screen.getByRole('combobox', { name: 'App' })).toHaveAttribute('data-value', '1')
    expect(lastQuery).toMatchObject({ app_id: 1 })
  })

  it('knows when the list was opened from an app', () => {
    expect(issuesFromApp('/issues', '?app=4&from=app')).toBe(4)
    expect(issuesFromApp('/issues', '?app=4')).toBeNull()
    expect(issuesFromApp('/issues', '?from=app')).toBeNull()
    expect(issuesFromApp('/issues/4', '?app=4&from=app')).toBeNull()
  })

  it('loads more up to the total', async () => {
    total = 250
    show()
    expect(screen.getByText('Showing 3 of 250')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Load more' }))
    expect(fetchNextPage).toHaveBeenCalled()
  })

  it('ticks rows for bulk actions, all shown at once, one reason for Ignore', async () => {
    const user = userEvent.setup()
    show()
    const bar = screen.getByRole('toolbar', { name: 'Bulk actions for issues' })
    expect(within(bar).getByText('3 issues')).toBeInTheDocument()
    await user.click(screen.getByRole('checkbox', { name: 'Select Issue critical 1' }))
    await user.click(screen.getByRole('checkbox', { name: 'Select Issue medium 2' }))
    expect(within(bar).getByText('2 selected')).toBeInTheDocument()
    expect(within(bar).queryByRole('button', { name: /Reopen/ })).toBeNull() // all open
    await user.click(within(bar).getByRole('button', { name: /Mark as fixed/ }))
    expect(bulk.mock.calls.at(-1)![0]).toEqual({ action: 'fix', ids: [1, 2], reason: '' })

    await user.click(screen.getByRole('checkbox', { name: 'Select all 3 issues shown' }))
    expect(within(bar).getByText('3 selected')).toBeInTheDocument()
    await user.click(within(bar).getByRole('button', { name: /Ignore/ }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByText('Ignore 3 issues')).toBeInTheDocument()
    await user.type(within(dialog).getByLabelText('Reason'), 'Staging copy')
    await user.click(within(dialog).getByRole('button', { name: 'Ignore' }))
    expect(bulk.mock.calls.at(-1)![0]).toEqual({
      action: 'ignore',
      ids: [1, 2, 3],
      reason: 'Staging copy',
    })
  })

  it('labels an issue you marked fixed', () => {
    ALL.push(issue(4, 'info', { status: 'fixed', manual_fixed: true }))
    show()
    expect(screen.getByText('Marked fixed by you')).toBeInTheDocument()
    ALL.pop()
  })

  it('links an issue to the GitHub issue SecFlash opened for it, from its panel', async () => {
    const url = 'https://github.com/me/shop/issues/12'
    const it5 = issue(5, 'critical', { github_issue: { number: 12, url } })
    ALL.push(it5)
    show()
    await userEvent.click(screen.getAllByRole('button', { name: new RegExp(it5.title) }).at(-1)!)
    const link = within(screen.getByRole('dialog')).getByRole('link', { name: 'GitHub #12' })
    expect(link).toHaveAttribute('href', url)
    expect(link).toHaveAttribute('target', '_blank')
    expect(link.closest('a[href="/issues/5"]')).toBeNull()
    ALL.pop()
  })

  it('filters by confidence: several levels, kept in the URL, sent to the API, cleared', async () => {
    const user = userEvent.setup()
    show()
    expect(lastQuery.confidence).toBeUndefined()
    const chips = within(screen.getByRole('group', { name: 'Confidence' }))
    await user.click(chips.getByRole('button', { name: 'Weak' }))
    expect(screen.getByTestId('where')).toHaveTextContent('?confidence=weak')
    expect(lastQuery).toMatchObject({ confidence: ['weak'] })
    await user.click(chips.getByRole('button', { name: 'Plausible' }))
    expect(screen.getByTestId('where')).toHaveTextContent('?confidence=plausible%2Cweak')
    expect(lastQuery).toMatchObject({ confidence: ['plausible', 'weak'] })
    expect(chips.getByRole('button', { name: 'Weak' })).toHaveAttribute('aria-pressed', 'true')
    await user.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(screen.getByTestId('where')).toHaveTextContent('')
    expect(lastQuery.confidence).toBeUndefined()
    expect(chips.getByRole('button', { name: 'All' })).toHaveAttribute('aria-pressed', 'true')
  })

  it('reads the confidence levels from a link and drops words that are not levels', () => {
    show('/issues?confidence=weak,sure')
    expect(lastQuery).toMatchObject({ confidence: ['weak'] })
    expect(readFilters(new URLSearchParams('confidence=Strong,nope')).confidence).toBe('strong')
    expect(writeFilters(readFilters(new URLSearchParams('confidence=weak,proven'))).toString()).toBe(
      'confidence=proven%2Cweak',
    )
  })

  it('shows the confidence bars on a row that has a level', () => {
    ALL.push(
      issue(9, 'medium', {
        confidence: 'weak',
        confidence_reason: 'In pnpm-lock.yaml, but nothing in the app imports it.',
      }),
    )
    show()
    expect(screen.getAllByRole('button', { name: 'Confidence: Weak' })).toHaveLength(1)
    ALL.pop()
  })

  it('shows an error with Retry instead of a blank list when the issues fail to load', async () => {
    failing = true
    show()
    expect(screen.getByRole('heading', { name: 'Could not load the issues' })).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(refetch).toHaveBeenCalled()
    failing = false
  })
})
