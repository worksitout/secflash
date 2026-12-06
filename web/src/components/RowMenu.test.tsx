// Tests for RowMenu: the ⋯ button and a right-click (or the menu key, which fires the same
// contextmenu event) open the same actions; admin-only actions are hidden from a member; the
// danger action sits last; an action with an address is a link. InlineName: Enter saves, Escape
// cancels, an unchanged or empty name cancels.
// Uses: vitest, @testing-library/react, RowMenu, AdminOnly (RoleContext). Used by: `pnpm test`.
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Pencil, Settings, Trash2 } from 'lucide-react'
import { MemoryRouter } from 'react-router'
import { RoleContext } from '@/components/AdminOnly'
import { InlineName, RowMenu, RowMenuButton, type RowAction } from './RowMenu'

const rename = vi.fn()
const remove = vi.fn()
const actions: RowAction[] = [
  { id: 'rename', label: 'Rename', icon: Pencil, onSelect: rename },
  { id: 'settings', label: 'Settings', icon: Settings, to: '/apps/1/settings' },
  { id: 'delete', label: 'Delete', icon: Trash2, admin: true, danger: true, onSelect: remove },
]

function row(admin = true) {
  return render(
    <MemoryRouter>
      <RoleContext.Provider value={admin}>
        <RowMenu actions={actions}>
          <div data-testid="row">
            Shop <RowMenuButton actions={actions} label="More actions for Shop" />
          </div>
        </RowMenu>
      </RoleContext.Provider>
    </MemoryRouter>,
  )
}

const names = () => screen.getAllByRole('menuitem').map((i) => i.textContent?.trim())

beforeEach(() => vi.clearAllMocks())

describe('row menu', () => {
  it('opens the same actions from the ⋯ button and from a right-click', async () => {
    row()
    await userEvent.click(screen.getByRole('button', { name: 'More actions for Shop' }))
    expect(names()).toEqual(['Rename', 'Settings', 'Delete'])
    await userEvent.keyboard('{Escape}')
    expect(screen.queryByRole('menu')).toBeNull()

    fireEvent.contextMenu(screen.getByTestId('row'))
    expect(await screen.findByRole('menu')).toBeInTheDocument()
    expect(names()).toEqual(['Rename', 'Settings', 'Delete'])
  })

  it('runs an action, and an action with an address is a link', async () => {
    row()
    fireEvent.contextMenu(screen.getByTestId('row'))
    expect(await screen.findByRole('menuitem', { name: 'Settings' })).toHaveAttribute(
      'href',
      '/apps/1/settings',
    )
    await userEvent.click(screen.getByRole('menuitem', { name: 'Delete' }))
    expect(remove).toHaveBeenCalledTimes(1)
  })

  it('hides admin-only actions from a member', async () => {
    row(false)
    await userEvent.click(screen.getByRole('button', { name: 'More actions for Shop' }))
    expect(names()).toEqual(['Rename', 'Settings'])
  })

  it('shows no button when nothing applies', () => {
    render(
      <RowMenuButton
        actions={[{ id: 'x', label: 'X', icon: Pencil, hide: true }]}
        label="More actions"
      />,
    )
    expect(screen.queryByRole('button')).toBeNull()
  })
})

describe('inline name', () => {
  const setup = () => {
    const onSave = vi.fn()
    const onCancel = vi.fn()
    render(<InlineName value="Shop" label="Name of Shop" onSave={onSave} onCancel={onCancel} />)
    return { onSave, onCancel, input: screen.getByRole('textbox', { name: 'Name of Shop' }) }
  }

  it('saves on Enter', async () => {
    const { onSave, input } = setup()
    await userEvent.clear(input)
    await userEvent.type(input, 'Store{Enter}')
    expect(onSave).toHaveBeenCalledWith('Store')
  })

  it('cancels on Escape, on an unchanged name and on leaving the field', async () => {
    const { onSave, onCancel, input } = setup()
    await userEvent.type(input, '{Escape}')
    expect(onCancel).toHaveBeenCalledTimes(1)
    await userEvent.type(input, '{Enter}')
    expect(onCancel).toHaveBeenCalledTimes(2)
    input.blur()
    expect(onCancel).toHaveBeenCalledTimes(3)
    expect(onSave).not.toHaveBeenCalled()
  })
})
