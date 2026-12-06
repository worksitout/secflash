// Tests for Settings → Trash: what is in Trash with who deleted it and when it goes for good,
// Restore at once, Delete forever only after the confirm, the empty state, the "Admins only" note
// for a member, and the days-left wording.
// Uses: vitest, @testing-library/react, TrashTab. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { RoleContext } from '@/components/AdminOnly'
import { goesIn, TrashTab } from './TrashTab'

const restore = vi.fn()
const forever = vi.fn()
let items: unknown[] = []

vi.mock('@/api/hooks-trash', () => ({
  useTrash: () => ({ data: items, isLoading: false, isError: false }),
  useRestoreFromTrash: () => ({ mutate: restore, isPending: false }),
  useDeleteForever: () => ({ mutate: forever, isPending: false }),
}))

const shop = {
  kind: 'app',
  id: 4,
  name: 'Shop',
  note: 'https://shop.test',
  deleted_at: '2026-11-01T10:00:00Z',
  deleted_by: 1,
  deleted_by_name: 'Alex',
  purge_at: '2026-12-01T10:00:00Z',
}

beforeEach(() => {
  vi.clearAllMocks()
  items = [shop]
})

describe('trash page', () => {
  it('lists what was deleted, by whom, with Restore and Delete forever', () => {
    render(<TrashTab />)
    expect(screen.getByText('Shop')).toBeInTheDocument()
    expect(screen.getByText('by Alex')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Restore/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Delete forever/ })).toBeInTheDocument()
  })

  it('restores at once', async () => {
    render(<TrashTab />)
    await userEvent.click(screen.getByRole('button', { name: /Restore/ }))
    expect(restore.mock.calls[0][0]).toEqual({ kind: 'app', id: 4 })
  })

  it('asks before deleting for good', async () => {
    render(<TrashTab />)
    await userEvent.click(screen.getByRole('button', { name: /Delete forever/ }))
    expect(forever).not.toHaveBeenCalled()
    expect(screen.getByRole('dialog', { name: 'Delete Shop forever?' })).toHaveTextContent(
      'This cannot be undone.',
    )
    await userEvent.click(screen.getAllByRole('button', { name: 'Delete forever' }).at(-1)!)
    expect(forever.mock.calls[0][0]).toEqual({ kind: 'app', id: 4 })
  })

  it('says when it is empty', () => {
    items = []
    render(<TrashTab />)
    expect(screen.getByText('Trash is empty')).toBeInTheDocument()
  })

  it('shows a member only the Admins only note', () => {
    render(
      <RoleContext.Provider value={false}>
        <TrashTab />
      </RoleContext.Provider>,
    )
    expect(screen.getByText(/Admins only/)).toBeInTheDocument()
    expect(screen.queryByText('Shop')).toBeNull()
  })

  it('counts the days left', () => {
    const now = new Date('2026-11-10T12:00:00Z').getTime()
    expect(goesIn('2026-11-10T13:00:00Z', now)).toBe('in 1 day')
    expect(goesIn('2026-11-22T12:00:00Z', now)).toBe('in 12 days')
    expect(goesIn('2026-11-09T12:00:00Z', now)).toBe('today')
  })
})
