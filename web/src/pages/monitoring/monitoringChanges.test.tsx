// Tests for Monitoring's Changes and Repo updates pages from the feed (tabs in the URL, the feed's
// limit, the scope picker) and the real Mark as expected.
// Uses: vitest, @testing-library/react, test/select, monitoringTestSetup. Used by: `pnpm test`.
import {
  data,
  setExpected,
  open,
  where,
  rowList,
  row,
  resetMonitoringData,
} from './monitoringTestSetup'
import { fireEvent, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { pickOption } from '@/test/select'
import type { FeedRow } from '@/api/hooks-monitoring'

beforeEach(resetMonitoringData)

describe('Changes', () => {
  const three = () => [
    row({ id: 1, title: 'New one' }),
    row({ id: 2, title: 'Gone one', change: 'fixed', status: 'fixed', severity: 'medium' }),
    row({ id: 3, title: 'Back one', change: 'came_back', app_name: 'admin', project: 'Tools' }),
  ]

  it('shows what happened to each issue, with its source and code', () => {
    data.feed = three()
    open('/monitoring/changes')
    const list = within(rowList('Changes'))
    expect(list.getByText('New')).toBeInTheDocument()
    expect(list.getByText('Came back')).toBeInTheDocument()
    expect(list.getAllByText('SF-SEC-101')).toHaveLength(3)
    expect(list.getAllByText('shop')).toHaveLength(2)
  })

  it('says what it does not track', () => {
    open('/monitoring/changes')
    expect(screen.getByText('Changes on servers aren’t tracked here yet.')).toBeInTheDocument()
  })

  it('opens the view named in the URL', () => {
    data.feed = three()
    open('/monitoring/changes?tab=fixed')
    expect(screen.getByRole('combobox', { name: 'Show' })).toHaveTextContent('Fixed')
    expect(within(rowList('Changes')).getByText('Gone one')).toBeInTheDocument()
    expect(within(rowList('Changes')).queryByText('New one')).toBeNull()
  })

  it('has no project or app dropdown of its own: the scope picker narrows it', async () => {
    data.feed = three()
    open('/monitoring/changes')
    expect(screen.queryByRole('combobox', { name: 'App' })).toBeNull()
    expect(screen.queryByRole('combobox', { name: 'Project' })).toBeNull()
    await pickOption(userEvent, screen.getByRole('combobox', { name: 'Scope' }), 'admin')
    expect(where()).toBe('/monitoring/changes?project=8&app=2')
  })

  it('says hosting accounts are outside a picked project, on their tab', () => {
    open('/monitoring/changes?project=7&tab=hosting')
    expect(screen.getByText(/Hosting accounts belong to no project/)).toBeInTheDocument()
  })

  it('has a table of the numbers under the chart', () => {
    data.feed = three()
    open('/monitoring/changes')
    expect(screen.getByRole('heading', { name: 'Changes per day' })).toBeInTheDocument()
  })

  // The Came back tab keeps the list short: the note goes by what the API sent.
  const rows = (n: number) => Array.from({ length: n }, (_, id) => row({ id }))

  it('says so when the feed is full, as older changes may be cut off', () => {
    data.feed = rows(500)
    open('/monitoring/changes?tab=back')
    expect(screen.getByText(/stops at the newest 500 changes/)).toBeInTheDocument()
  })

  it('says nothing while the feed is under its limit', () => {
    data.feed = rows(499)
    open('/monitoring/changes?tab=back')
    expect(screen.queryByText(/stops at the newest/)).toBeNull()
  })
})

describe('Repo updates', () => {
  const pushed = (over: Partial<FeedRow>) =>
    row({ repo: 'acme/shop', push: true, commit: 'abc1234', ...over })

  it("says so when no repo is connected, so it doesn't look clean", () => {
    open('/monitoring/repo-updates')
    expect(screen.getByText('No repo connected')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open setup steps' })).toHaveAttribute(
      'href',
      '/monitoring/overview?tab=setup',
    )
  })

  it('shows only what a push left open, with its commit', () => {
    data.repos = [{ type: 'repo', name: 'acme/shop', project: 'Store' }]
    data.feed = [
      pushed({ id: 1, title: 'From a push' }),
      row({ id: 2, title: 'From a weekly report', repo: 'acme/shop' }),
      pushed({ id: 3, title: 'Fixed by a push', change: 'fixed', status: 'fixed' }),
    ]
    open('/monitoring/repo-updates')
    const list = within(rowList('Repo updates'))
    expect(list.getByText('From a push')).toBeInTheDocument()
    expect(list.getByText('Commit abc1234')).toBeInTheDocument()
    expect(list.queryByText('From a weekly report')).toBeNull()
    expect(list.queryByText('Fixed by a push')).toBeNull()
  })

  it('drops what a push added once it has been fixed', () => {
    data.repos = [{ type: 'repo', name: 'acme/shop', project: 'Store' }]
    data.feed = [
      pushed({ id: 1, title: 'Still open' }),
      pushed({ id: 2, title: 'Added and later fixed', status: 'fixed' }),
    ]
    open('/monitoring/repo-updates')
    const list = within(rowList('Repo updates'))
    expect(list.getByText('Still open')).toBeInTheDocument()
    expect(list.queryByText('Added and later fixed')).toBeNull()
  })

  it('keeps package holes on the Packages tab', () => {
    data.repos = [{ type: 'repo', name: 'acme/shop', project: 'Store' }]
    data.feed = [
      pushed({ id: 1, title: 'lodash has a hole', package: true }),
      pushed({ id: 2, title: 'A key was committed' }),
    ]
    open('/monitoring/repo-updates?tab=packages')
    expect(within(rowList('Repo updates')).getByText('lodash has a hole')).toBeInTheDocument()
    expect(within(rowList('Repo updates')).queryByText('A key was committed')).toBeNull()
  })

  it('says so here too when the feed is full', () => {
    data.repos = [{ type: 'repo', name: 'acme/shop', project: 'Store' }]
    data.feed = Array.from({ length: 500 }, (_, id) => row({ id }))
    open('/monitoring/repo-updates')
    expect(screen.getByText(/stops at the newest 500 changes/)).toBeInTheDocument()
  })

  it("names the repo's pushes only when a repo is picked", async () => {
    data.repos = [{ type: 'repo', name: 'acme/shop', project: 'Store' }]
    data.feed = [pushed({ id: 1 })]
    open('/monitoring/repo-updates')
    expect(screen.getByText('Pick a repo above to see its pushes.')).toBeInTheDocument()
    await pickOption(userEvent, screen.getByRole('combobox', { name: 'Repo' }), 'acme/shop')
    expect(screen.getByRole('heading', { name: 'Pushes to acme/shop' })).toBeInTheDocument()
  })
})

describe('Mark as expected', () => {
  it('uses the real action on an open issue, and the row leaves', async () => {
    data.feed = [row({ title: 'Open one' })]
    open('/monitoring/changes')
    fireEvent.click(screen.getByRole('button', { name: 'Mark as expected' }))
    expect(screen.queryByText('Open one')).toBeNull()
    expect(setExpected).toHaveBeenCalled()
    expect(await screen.findByText('Marked as expected')).toBeInTheDocument()
  })

  it('offers nothing on a fixed one', () => {
    data.feed = [row({ change: 'fixed', status: 'fixed' })]
    open('/monitoring/changes')
    expect(screen.queryByRole('button', { name: 'Mark as expected' })).toBeNull()
  })

  it('offers nothing on an uptime issue, which the API refuses', () => {
    data.feed = [row({ title: 'shop is down', code: 'SF-UPT-101' })]
    open('/monitoring/changes')
    expect(screen.queryByRole('button', { name: 'Mark as expected' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: /shop is down/ }))
    const panel = within(screen.getByRole('dialog'))
    expect(panel.getByRole('link', { name: /Open issue page/ })).toHaveAttribute(
      'href',
      '/issues/11',
    )
    expect(panel.queryByRole('button', { name: 'Mark as expected' })).toBeNull()
  })
})
