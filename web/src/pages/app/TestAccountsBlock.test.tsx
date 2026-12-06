// Tests for App settings → Accounts for the logged-in visit: each account says Set or Not set, a
// saved secret shows only as "Saved" and is left out of a save unless something new was typed,
// a pasted session has its own fields, and Remove asks the API to remove that account.
// Uses: vitest, @testing-library/react, TestAccountsBlock (hooks mocked). Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { TestAccounts } from '@/api/hooks-test-accounts'
import type { App } from '@/api/types'
import { TestAccountsBlock } from './TestAccountsBlock'
import { pickOption } from '@/test/select'

const save = vi.fn()
const remove = vi.fn()
let accounts: TestAccounts = { a: null, b: null, ready: false }
vi.mock('@/api/hooks-test-accounts', () => ({
  useTestAccounts: () => ({ data: accounts }),
  useSaveTestAccount: () => ({ mutate: save, isPending: false }),
  useRemoveTestAccount: () => ({ mutate: remove, isPending: false }),
}))
vi.mock('@/lib/unsaved', () => ({ useUnsaved: () => undefined }))

const app = { id: 4, host: 'shop.example' } as unknown as App
const saved = {
  slot: 'a',
  method: 'form',
  login_url: 'https://shop.example/login',
  username: 'alice@shop.example',
  identifier: null,
  user_selector: null,
  pass_selector: null,
  submit_selector: null,
  api_origin: null,
  password_set: true,
  cookie_set: false,
  authorization_set: false,
  ready: true,
}

beforeEach(() => {
  save.mockReset()
  remove.mockReset()
  accounts = { a: null, b: null, ready: false }
})

describe('TestAccountsBlock', () => {
  it('shows what is set and never a saved secret', () => {
    accounts = { a: saved, b: null, ready: false }
    render(<TestAccountsBlock app={app} />)
    const a = screen.getByRole('group', { name: 'Account A' })
    expect(within(a).getByText('Set')).toBeInTheDocument()
    expect(within(a).getByLabelText('Login name')).toHaveValue('alice@shop.example')
    const password = within(a).getByLabelText('Password')
    expect(password).toHaveValue('')
    expect(password).toHaveAttribute('placeholder', 'Saved')
    expect(password).toHaveAttribute('type', 'password')
    const b = screen.getByRole('group', { name: 'Account B' })
    expect(within(b).getByText('Not set')).toBeInTheDocument()
    expect(within(b).queryByRole('button', { name: 'Remove' })).not.toBeInTheDocument()
  })

  it('keeps a saved password unless a new one is typed', async () => {
    const user = userEvent.setup()
    accounts = { a: saved, b: null, ready: false }
    render(<TestAccountsBlock app={app} />)
    const a = screen.getByRole('group', { name: 'Account A' })
    expect(within(a).getByRole('button', { name: 'Save' })).toBeDisabled()
    await user.type(within(a).getByLabelText('Name field'), '#email')
    await user.click(within(a).getByRole('button', { name: 'Save' }))
    const sent = save.mock.calls[0][0]
    expect(sent.slot).toBe('a')
    expect(sent.body).toMatchObject({ method: 'form', user_selector: '#email' })
    expect(sent.body).not.toHaveProperty('password')
    await user.type(within(a).getByLabelText('Password'), 'new-pass')
    await user.click(within(a).getByRole('button', { name: 'Save' }))
    expect(save.mock.calls[1][0].body.password).toBe('new-pass')
  })

  it('takes a pasted session for the other account', async () => {
    const user = userEvent.setup()
    render(<TestAccountsBlock app={app} />)
    const b = screen.getByRole('group', { name: 'Account B' })
    await pickOption(user, within(b).getByLabelText('Sign in with'), 'Pasted session')
    expect(within(b).queryByLabelText('Login page')).not.toBeInTheDocument()
    await user.type(within(b).getByLabelText('Cookie'), 'sid=abc')
    await user.type(within(b).getByLabelText('API address'), 'https://api.shop.example')
    await user.click(within(b).getByRole('button', { name: 'Save' }))
    expect(save.mock.calls[0][0]).toMatchObject({
      slot: 'b',
      body: { method: 'session', cookie: 'sid=abc', api_origin: 'https://api.shop.example' },
    })
    expect(save.mock.calls[0][0].body).not.toHaveProperty('authorization')
  })

  it('removes one account', async () => {
    const user = userEvent.setup()
    accounts = { a: saved, b: null, ready: false }
    render(<TestAccountsBlock app={app} />)
    await user.click(screen.getByRole('button', { name: 'Remove' }))
    expect(remove.mock.calls[0][0]).toBe('a')
  })
})
