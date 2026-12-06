// Tests for the shared dropdown: it shows the picked option, opens on click and by keyboard,
// reports the picked value, skips disabled options, filters with the search box, lets a typed
// value be picked when asked to, and takes its name from a label.
// Uses: vitest, @testing-library/react, ui/select. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Select, type SelectProps } from '@/components/ui/select'

const onValueChange = vi.fn()

function setup(props: Partial<SelectProps> = {}) {
  render(
    <>
      <label htmlFor="fruit">Fruit</label>
      <Select id="fruit" value="apple" onValueChange={onValueChange} {...props}>
        <option value="apple">Apple</option>
        <option value="banana" disabled>
          Banana
        </option>
        <option value="cherry">Cherry</option>
      </Select>
    </>,
  )
  return { user: userEvent.setup(), field: screen.getByRole('combobox', { name: 'Fruit' }) }
}

beforeEach(() => onValueChange.mockReset())

describe('Select', () => {
  it('shows the picked option and reports a click on another', async () => {
    const { user, field } = setup()
    expect(field).toHaveTextContent('Apple')
    expect(screen.queryByRole('listbox')).toBeNull()
    await user.click(field)
    expect(screen.getByRole('option', { name: 'Apple' })).toHaveAttribute('aria-selected', 'true')
    await user.click(screen.getByRole('option', { name: 'Cherry' }))
    expect(onValueChange).toHaveBeenCalledWith('cherry')
    expect(screen.queryByRole('listbox')).toBeNull()
    expect(field).toHaveFocus()
  })

  it('works from the keyboard and skips a disabled option', async () => {
    const { user, field } = setup()
    field.focus()
    await user.keyboard('{ArrowDown}')
    expect(screen.getByRole('listbox')).toBeInTheDocument()
    await user.keyboard('{ArrowDown}{Enter}')
    expect(onValueChange).toHaveBeenCalledWith('cherry')
  })

  it('jumps to an option by its first letters, and Escape picks nothing', async () => {
    const { user, field } = setup()
    await user.click(field)
    await user.keyboard('ch')
    expect(screen.getByRole('listbox')).toHaveAttribute(
      'aria-activedescendant',
      screen.getByRole('option', { name: 'Cherry' }).id,
    )
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('listbox')).toBeNull()
    expect(onValueChange).not.toHaveBeenCalled()
  })

  it('never picks a disabled option', async () => {
    const { user, field } = setup()
    await user.click(field)
    await user.click(screen.getByRole('option', { name: 'Banana' }))
    expect(onValueChange).not.toHaveBeenCalled()
  })

  it('filters with the search box and can take what was typed', async () => {
    const { user, field } = setup({ search: true, allowCustom: true, value: '' })
    await user.click(field)
    await user.type(screen.getByRole('searchbox'), 'che')
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['Cherry', 'Use “che”'])
    await user.keyboard('{Enter}')
    expect(onValueChange).toHaveBeenCalledWith('cherry')
    await user.click(field)
    await user.type(screen.getByRole('searchbox'), 'owner/repo')
    await user.click(screen.getByRole('option', { name: 'Use “owner/repo”' }))
    expect(onValueChange).toHaveBeenLastCalledWith('owner/repo')
  })

  it('shows the placeholder while nothing is picked, and stays shut when disabled', async () => {
    const { user, field } = setup({ value: '', placeholder: 'Pick a fruit', disabled: true })
    expect(field).toHaveTextContent('Pick a fruit')
    await user.click(field)
    expect(screen.queryByRole('listbox')).toBeNull()
  })

  it('shows the first option for a value the list does not hold, as a native select does', () => {
    const { field } = setup({ value: 'kiwi' })
    expect(field).toHaveTextContent('Apple')
  })

  it('takes options with a leading icon', async () => {
    render(
      <Select
        aria-label="Tracker"
        value="a"
        onValueChange={onValueChange}
        options={[
          { value: 'a', label: 'Alpha', icon: <svg data-testid="icon-a" /> },
          { value: 'b', label: 'Beta' },
        ]}
      />,
    )
    const field = screen.getByRole('combobox', { name: 'Tracker' })
    expect(field).toContainElement(screen.getByTestId('icon-a'))
    await userEvent.click(field)
    expect(screen.getAllByRole('option')).toHaveLength(2)
  })
})
