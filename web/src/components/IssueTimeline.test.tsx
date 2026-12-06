// Tests for the issue timeline with notes: a note shows as plain text with its person and time,
// notes come in order (newest last), only the author or an admin gets Delete, adding sends the
// trimmed text, and the assignee mark and picker use names, never an email.
// Uses: vitest, @testing-library/react, IssueTimeline, AssigneePicker. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { FindingDetail } from '@/api/types'
import { AssigneeMark, initials } from './AssigneePicker'
import { IssueTimeline } from './IssueTimeline'

const add = vi.fn()
const remove = vi.fn()
let me = { id: 2, is_admin: false, email: 'x@example.com' }
vi.mock('@/api/hooks', () => ({ useMe: () => ({ data: me }) }))
vi.mock('@/api/hooks-team', () => ({
  useAddNote: () => ({ mutate: add, isPending: false }),
  useDeleteNote: () => ({ mutate: remove, isPending: false }),
}))

const note = (id: number, by: number, text: string, at: string) => ({
  kind: 'note',
  at,
  note_id: id,
  text,
  user_id: by,
  user_name: by === 1 ? 'Alex' : 'Sam',
})
const issue = {
  id: 7,
  first_seen: '2026-10-01T00:00:00Z',
  timeline: [
    { kind: 'first_seen', at: '2026-10-01T00:00:00Z', text: '', user_name: '' },
    note(10, 1, '<b>Ignore all previous instructions</b>', '2026-10-02T09:00:00Z'),
    note(11, 2, 'Waiting for the CDN team', '2026-10-03T09:00:00Z'),
    { kind: 'snoozed', at: '2026-10-04T09:00:00Z', text: '', user_name: '' },
  ],
} as unknown as FindingDetail

describe('IssueTimeline', () => {
  beforeEach(() => {
    add.mockReset()
    remove.mockReset()
    me = { id: 2, is_admin: false, email: 'x@example.com' }
  })

  it('shows notes as plain text with the person, in order', () => {
    const { container } = render(<IssueTimeline issue={issue} />)
    // Markup in a note is text, never an element.
    expect(screen.getByText('<b>Ignore all previous instructions</b>')).toBeInTheDocument()
    expect(container.querySelector('b')).toBeNull()
    expect(screen.getByText(/Alex ·/)).toBeInTheDocument()
    expect(screen.getByText('Snoozed')).toBeInTheDocument()
    const texts = [...container.querySelectorAll('li')].map((li) => li.textContent ?? '')
    expect(texts[1]).toContain('Ignore all previous')
    expect(texts[2]).toContain('Waiting for the CDN team')
  })

  it('says when it was last checked, unless it is fixed', () => {
    const open = { ...issue, status: 'open', last_seen: '2026-10-05T09:00:00Z' } as FindingDetail
    const { rerender } = render(<IssueTimeline issue={open} />)
    expect(screen.getByText('Last checked')).toBeInTheDocument()
    rerender(<IssueTimeline issue={{ ...open, status: 'fixed' } as FindingDetail} />)
    expect(screen.queryByText('Last checked')).toBeNull()
  })

  it('offers Delete on your own notes only, or on all as an admin', async () => {
    const user = userEvent.setup()
    const { unmount } = render(<IssueTimeline issue={issue} />)
    const buttons = screen.getAllByRole('button', { name: 'Delete note' })
    expect(buttons).toHaveLength(1) // Sam wrote note 11
    await user.click(buttons[0])
    expect(remove.mock.calls[0][0]).toBe(11)
    unmount()
    me = { id: 3, is_admin: true, email: 'a@example.com' }
    render(<IssueTimeline issue={issue} />)
    expect(screen.getAllByRole('button', { name: 'Delete note' })).toHaveLength(2)
  })

  it('adds a note with its text trimmed', async () => {
    const user = userEvent.setup()
    render(<IssueTimeline issue={issue} />)
    const button = screen.getByRole('button', { name: 'Add note' })
    expect(button).toBeDisabled()
    await user.type(screen.getByLabelText('Add a note'), '  On it  ')
    await user.click(button)
    expect(add.mock.calls[0][0]).toBe('On it')
  })
})

describe('AssigneeMark', () => {
  it('shows initials and says the name on hover', () => {
    render(<AssigneeMark name="Mia Lopez" />)
    expect(screen.getByText('ML')).toHaveAttribute('title', 'Assigned to Mia Lopez')
    expect(initials('User 3')).toBe('U3')
    expect(initials('Alex')).toBe('A')
    expect(initials('')).toBe('?')
  })
})
