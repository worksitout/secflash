// Tests for Settings → Account: new recovery codes ask for the password or an authenticator code
// first, send only the chosen proof, show the server's refusal, and show the codes once; the
// password change sends the current and new password; the email change asks for a code when email
// isn't set up; moving two-factor goes password + current code, then the new app's code, then
// new recovery codes; a link from the email is confirmed on arrival.
// Uses: vitest, @testing-library/react, AccountTab. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { AccountTab } from './AccountTab'

const post = vi.fn()
const get = vi.fn()
vi.mock('@/api/client', async () => {
  const real = await vi.importActual<typeof import('@/api/client')>('@/api/client')
  return {
    ...real,
    api: { POST: (...a: unknown[]) => post(...a), GET: (...a: unknown[]) => get(...a) },
  }
})
vi.mock('@/api/hooks', () => ({ useMe: () => ({ data: { email: 'me@example.com' } }) }))
vi.mock('@/pages/auth/RecoveryCodes', () => ({
  RecoveryCodes: ({ codes }: { codes: string[] }) => <ul>{codes.join(' ')}</ul>,
}))

const ok = (data: unknown) => ({ data, response: new Response(null, { status: 200 }) })

function show(path = '/settings/account') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>
        <AccountTab />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  post.mockReset()
  get.mockReset()
  get.mockImplementation((path: string) =>
    Promise.resolve(ok(path === '/api/auth/sessions' ? [] : { method: 'code' })),
  )
})

describe('AccountTab recovery codes', () => {
  it('asks for the password before making new codes', async () => {
    const user = userEvent.setup()
    post.mockResolvedValue(ok({ recovery_codes: ['aaaa-bbbb', 'cccc-dddd'] }))
    show()
    await user.click(screen.getByRole('button', { name: /New recovery codes/ }))
    expect(post).not.toHaveBeenCalled()
    await user.type(screen.getByLabelText('Password'), 'my password')
    await user.click(screen.getByRole('button', { name: /Make new codes/ }))
    expect(post).toHaveBeenCalledWith('/api/auth/recovery-codes', {
      body: { password: 'my password', code: '' },
    })
    expect(await screen.findByText('aaaa-bbbb cccc-dddd')).toBeInTheDocument()
  })

  it('takes an authenticator code instead and shows a refusal', async () => {
    const user = userEvent.setup()
    post.mockResolvedValue({
      error: { detail: 'that password or code is wrong' },
      response: new Response(null, { status: 403 }),
    })
    show()
    await user.click(screen.getByRole('button', { name: /New recovery codes/ }))
    await user.click(screen.getByRole('button', { name: 'Authenticator code' }))
    await user.type(screen.getByLabelText('Code from your app'), '123456')
    await user.click(screen.getByRole('button', { name: /Make new codes/ }))
    expect(post).toHaveBeenCalledWith('/api/auth/recovery-codes', {
      body: { password: '', code: '123456' },
    })
    expect(await screen.findByRole('alert')).toHaveTextContent('that password or code is wrong')
  })
})

describe('AccountTab self-service', () => {
  it('changes the password with the current one', async () => {
    const user = userEvent.setup()
    post.mockResolvedValue({ data: undefined, response: new Response(null, { status: 204 }) })
    show()
    await user.click(screen.getByRole('button', { name: /Change password/ }))
    await user.type(screen.getByLabelText('Current password'), 'old password')
    await user.type(screen.getByLabelText(/New password/), 'a long new passphrase')
    await user.click(screen.getByRole('button', { name: 'Change password' }))
    expect(post).toHaveBeenCalledWith('/api/auth/account/password', {
      body: { current_password: 'old password', new_password: 'a long new passphrase' },
    })
  })

  it('asks for a code to change the email when email is not set up', async () => {
    const user = userEvent.setup()
    post.mockResolvedValue(ok({ status: 'changed', email: 'new@example.com' }))
    show()
    await user.click(screen.getByRole('button', { name: /Change email/ }))
    await user.type(screen.getByLabelText('New email'), 'new@example.com')
    await user.type(screen.getByLabelText('Password'), 'pw')
    await user.type(await screen.findByLabelText('Code from your app'), '123456')
    await user.click(screen.getByRole('button', { name: 'Change email' }))
    expect(post).toHaveBeenCalledWith('/api/auth/account/email', {
      body: { new_email: 'new@example.com', password: 'pw', code: '123456' },
    })
  })

  it('moves two-factor in two steps and shows new recovery codes', async () => {
    const user = userEvent.setup()
    post
      .mockResolvedValueOnce(ok({ secret: 'NEWSECRET', otpauth_uri: 'otpauth://x', sealed: 's' }))
      .mockResolvedValueOnce(ok({ recovery_codes: ['1111-2222'] }))
    show()
    await user.click(screen.getByRole('button', { name: /Move to a new phone/ }))
    await user.type(screen.getByLabelText('Password'), 'pw')
    await user.type(screen.getByLabelText('Code from your current app'), '111111')
    await user.click(screen.getByRole('button', { name: 'Next' }))
    expect(await screen.findByText('NEWSECRET')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Code from the new app'), '222222')
    await user.click(screen.getByRole('button', { name: 'Move two-factor' }))
    expect(post).toHaveBeenLastCalledWith('/api/auth/account/two-factor/confirm', {
      body: { sealed: 's', code: '222222' },
    })
    expect(await screen.findByText('1111-2222')).toBeInTheDocument()
  })

  it('confirms an email link on arrival', async () => {
    post.mockResolvedValue(ok({ status: 'changed', email: 'new@example.com' }))
    show('/settings/account?confirm_email=tok')
    await vi.waitFor(() =>
      expect(post).toHaveBeenCalledWith('/api/auth/account/email/confirm', {
        body: { token: 'tok' },
      }),
    )
  })
})
