// Tests for the app pages' issue lists: tick rows, Re-check them together, only the actions that
// fit show, and the toast text for what happened and what was skipped.
// Uses: vitest, @testing-library/react, IssueList, IssueBulkActions. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { Finding } from '@/api/types'
import { bulkMessage } from './IssueBulkActions'
import { IssueList } from './IssueList'
import { pickOption } from '@/test/select'

const bulk = vi.fn()
vi.mock('@/api/hooks-issues', () => ({
  useBulkIssues: () => ({ mutate: bulk, isPending: false }),
}))

vi.mock('@/api/hooks-team', () => ({
  usePeople: () => ({
    data: [
      { id: 1, name: 'Alex' },
      { id: 2, name: 'Sam' },
    ],
  }),
  useAssign: () => ({ mutate: vi.fn(), isPending: false }),
}))

const issue = (id: number, source = 'headers') =>
  ({
    id,
    app_id: 1,
    title: `Issue ${id}`,
    location: 'https://shop.test/',
    severity: 'medium',
    status: 'open',
    source,
    manual_fixed: false,
    evidence: {},
    first_seen: '2026-10-01T00:00:00Z',
  }) as unknown as Finding

describe('IssueList bulk actions', () => {
  it('re-checks the ticked issues together', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <IssueList items={[issue(1), issue(2), issue(3, 'uptime')]} loading={false} emptyText="" />
      </MemoryRouter>,
    )
    const bar = screen.getByRole('toolbar')
    expect(within(bar).queryByRole('button', { name: /Re-check/ })).toBeNull() // nothing ticked
    await user.click(screen.getByRole('checkbox', { name: 'Select Issue 3' }))
    // Uptime closes by itself: no Re-check for it alone.
    expect(within(bar).queryByRole('button', { name: /Re-check/ })).toBeNull()
    await user.click(screen.getByRole('checkbox', { name: 'Select Issue 1' }))
    await user.click(within(bar).getByRole('button', { name: /Re-check/ }))
    expect(bulk.mock.calls.at(-1)![0]).toEqual({ action: 'recheck', ids: [1, 3], reason: '' })
    // The rows still open their issue, through its panel.
    await user.click(screen.getByRole('button', { name: /^Issue 2/ }))
    expect(
      within(screen.getByRole('dialog')).getByRole('link', { name: /Open issue page/ }),
    ).toHaveAttribute('href', '/issues/2')
  })

  it('marks the ticked issues as expected, and only offers it for open ones', async () => {
    const user = userEvent.setup()
    const fixed = { ...issue(2), status: 'fixed' } as Finding
    render(
      <MemoryRouter>
        <IssueList items={[issue(1), fixed, issue(3, 'uptime')]} loading={false} emptyText="" />
      </MemoryRouter>,
    )
    const bar = screen.getByRole('toolbar')
    await user.click(screen.getByRole('checkbox', { name: 'Select Issue 3' }))
    expect(within(bar).queryByRole('button', { name: /Mark as expected/ })).toBeNull() // uptime
    await user.click(screen.getByRole('checkbox', { name: 'Select Issue 2' }))
    expect(within(bar).queryByRole('button', { name: /Mark as expected/ })).toBeNull() // fixed
    await user.click(screen.getByRole('checkbox', { name: 'Select Issue 1' }))
    await user.click(within(bar).getByRole('button', { name: /Mark as expected/ }))
    expect(bulk.mock.calls.at(-1)![0]).toEqual({ action: 'expect', ids: [1, 2, 3], reason: '' })
  })

  it('assigns the ticked issues to a person, or to nobody', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <IssueList items={[issue(1), issue(2)]} loading={false} emptyText="" />
      </MemoryRouter>,
    )
    const bar = screen.getByRole('toolbar')
    await user.click(screen.getByRole('checkbox', { name: 'Select Issue 1' }))
    await user.click(screen.getByRole('checkbox', { name: 'Select Issue 2' }))
    await pickOption(user, within(bar).getByRole('combobox', { name: 'Assign to' }), '2')
    expect(bulk.mock.calls.at(-1)![0]).toEqual({
      action: 'assign',
      ids: [1, 2],
      reason: '',
      extra: { assignee_id: 2 },
    })
    await pickOption(user, within(bar).getByRole('combobox', { name: 'Assign to' }), 'none')
    expect(bulk.mock.calls.at(-1)![0]).toMatchObject({ action: 'unassign', ids: [1, 2] })
  })

  it('snoozes the ticked open issues until a day', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <IssueList items={[issue(1), issue(2, 'uptime')]} loading={false} emptyText="" />
      </MemoryRouter>,
    )
    const bar = screen.getByRole('toolbar')
    await user.click(screen.getByRole('checkbox', { name: 'Select Issue 2' }))
    expect(within(bar).queryByRole('button', { name: /Snooze/ })).toBeNull() // uptime
    await user.click(screen.getByRole('checkbox', { name: 'Select Issue 1' }))
    await user.click(within(bar).getByRole('button', { name: /Snooze/ }))
    const dialog = screen.getByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Tomorrow' }))
    await user.type(within(dialog).getByLabelText('Reason (optional)'), 'after the sale')
    await user.click(within(dialog).getByRole('button', { name: /^Snooze until/ }))
    expect(bulk.mock.calls.at(-1)![0]).toEqual({
      action: 'snooze',
      ids: [1, 2],
      reason: 'after the sale',
      extra: { until: new Date(Date.now() + 86_400_000).toISOString().slice(0, 10) },
    })
  })

  it('says what happened and what was skipped', () => {
    expect(
      bulkMessage('recheck', {
        action: 'recheck',
        changed: 2,
        scan_ids: [7],
        skipped: [{ id: 3, reason: 'uptime closes by itself' }],
      }),
    ).toBe('Re-check started for 2 issues (1 re-check). 1 skipped: uptime closes by itself.')
    expect(bulkMessage('fix', { action: 'fix', changed: 1, skipped: [], scan_ids: [] })).toBe(
      'Marked fixed: 1 issue.',
    )
    expect(bulkMessage('expect', { action: 'expect', changed: 2, skipped: [], scan_ids: [] })).toBe(
      'Marked as expected: 2 issues.',
    )
  })
})
