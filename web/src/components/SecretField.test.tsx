// Tests for SecretField's Clear: a saved key goes only after the confirm, and Cancel keeps it.
// Uses: vitest, @testing-library/react, SecretField. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SecretField } from './SecretField'

function show() {
  const onClear = vi.fn()
  render(<SecretField id="k" label="Hetzner token" isSet onSave={() => {}} onClear={onClear} />)
  return onClear
}

describe('SecretField Clear', () => {
  it('asks first and removes nothing on the first click', async () => {
    const onClear = show()
    await userEvent.click(screen.getByRole('button', { name: 'Clear' }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByText('Clear Hetzner token?')).toBeInTheDocument()
    expect(onClear).not.toHaveBeenCalled()
  })

  it('keeps the key on Cancel', async () => {
    const onClear = show()
    await userEvent.click(screen.getByRole('button', { name: 'Clear' }))
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }))
    expect(onClear).not.toHaveBeenCalled()
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('removes the key once confirmed', async () => {
    const onClear = show()
    await userEvent.click(screen.getByRole('button', { name: 'Clear' }))
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Clear' }))
    expect(onClear).toHaveBeenCalledOnce()
    expect(screen.queryByRole('dialog')).toBeNull()
  })
})
