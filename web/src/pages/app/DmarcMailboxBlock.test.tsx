// Tests for the DMARC reports mailbox in App settings: a saved password shows only as "Saved,
// encrypted" and is left out of a save unless replaced, a new mailbox sends what was typed, Test the
// connection asks the API and shows the answer once the job is done, and the state mark says
// Connected or Needs attention.
// Uses: vitest, @testing-library/react, DmarcMailboxBlock (hooks mocked). Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { DmarcMailbox } from '@/api/hooks-dmarc'
import type { App } from '@/api/types'
import { DmarcMailboxBlock } from './DmarcMailboxBlock'

const save = vi.fn()
const test = vi.fn()
let box: DmarcMailbox | null = null
vi.mock('@/api/hooks-dmarc', () => ({
  useDmarcMailbox: () => ({ data: box, isLoading: false }),
  useSaveDmarcMailbox: () => ({ mutate: save, isPending: false }),
  useTestDmarcMailbox: () => ({ mutate: test, isPending: false }),
}))
vi.mock('@/lib/unsaved', () => ({ useUnsaved: () => undefined }))

const app = { id: 4, host: 'shop.harborgoods.example' } as unknown as App
const SAVED: DmarcMailbox = {
  host: 'imap.harborgoods.example',
  port: 993,
  username: 'dmarc-reports',
  password_set: true,
  folder: 'DMARC',
  every_hours: 1,
  move_done: true,
  alert_unknown: true,
  read_at: new Date().toISOString(),
  read_status: 'ok',
  read_error: '',
  read_new: 3,
  test_status: null,
  test_at: null,
  test_message: '',
}

beforeEach(() => {
  save.mockReset()
  test.mockReset()
  box = null
})

describe('DmarcMailboxBlock', () => {
  it('shows a saved mailbox without its password', () => {
    box = SAVED
    render(<DmarcMailboxBlock app={app} />)
    expect(screen.getByLabelText('IMAP server')).toHaveValue('imap.harborgoods.example')
    expect(screen.getByLabelText('Port')).toHaveValue('993')
    expect(screen.getByText('Saved, encrypted')).toBeInTheDocument()
    expect(screen.queryByDisplayValue(/password/i)).not.toBeInTheDocument()
    expect(screen.getByTestId('tool-state')).toHaveTextContent('Connected')
    expect(screen.getByLabelText('Move read reports to the folder DMARC/Done')).toBeChecked()
    expect(screen.getByText(/3 new reports/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('keeps the saved password unless it is replaced', async () => {
    const user = userEvent.setup()
    box = SAVED
    render(<DmarcMailboxBlock app={app} />)
    await user.clear(screen.getByLabelText('Folder'))
    await user.type(screen.getByLabelText('Folder'), 'Reports')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    const sent = save.mock.calls[0][0]
    expect(sent).toMatchObject({ host: 'imap.harborgoods.example', folder: 'Reports', port: 993 })
    expect(sent).not.toHaveProperty('password')
    await user.click(screen.getByRole('button', { name: 'Replace' }))
    await user.type(screen.getByLabelText('Password'), 'new-secret')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(save.mock.calls[1][0].password).toBe('new-secret')
  })

  it('sends a new mailbox as typed', async () => {
    const user = userEvent.setup()
    render(<DmarcMailboxBlock app={app} />)
    expect(screen.getByRole('button', { name: /Test the connection/ })).toBeDisabled()
    await user.type(screen.getByLabelText('IMAP server'), 'imap.example.com')
    await user.type(screen.getByLabelText('User name'), 'reports')
    await user.type(screen.getByLabelText('Password'), 'pw-123')
    await user.click(screen.getByLabelText(/Alert me when an unknown server/))
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(save.mock.calls[0][0]).toEqual({
      host: 'imap.example.com',
      port: 993,
      username: 'reports',
      password: 'pw-123',
      folder: 'DMARC',
      every_hours: 1,
      move_done: false,
      alert_unknown: false,
    })
  })

  it('tests the connection and shows the answer', async () => {
    const user = userEvent.setup()
    box = SAVED
    const { rerender } = render(<DmarcMailboxBlock app={app} />)
    await user.click(screen.getByRole('button', { name: /Test the connection/ }))
    expect(test).toHaveBeenCalled()
    box = { ...SAVED, test_status: 'queued' }
    rerender(<DmarcMailboxBlock app={app} />)
    expect(screen.getByText('Testing the connection')).toBeInTheDocument()
    box = {
      ...SAVED,
      read_status: null,
      test_status: 'failed',
      test_message: 'The mail server refused the user name or password',
    }
    rerender(<DmarcMailboxBlock app={app} />)
    expect(screen.getByRole('status')).toHaveTextContent('refused the user name or password')
    expect(screen.getByTestId('tool-state')).toHaveTextContent('Needs attention')
  })
})
