// Tests for the Email card: the Provider dropdown fills host, port and security and swaps in that
// provider's steps, regions pick the host, Resend fills its fixed user, Save sends the security and
// provider, and an install from before the dropdown finds its provider and keeps its port's security.
// Uses: vitest, @testing-library/react, IntegrationsModal (opened on its grid), lib/emailProviders. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { detectProvider, securityFromPort } from '@/lib/emailProviders'
import { IntegrationsModal } from './IntegrationsModal'
import { pickOption } from '@/test/select'

const h = vi.hoisted(() => ({
  values: {} as Record<string, string>,
  save: vi.fn(),
}))

vi.mock('@/api/hooks-cloud', () => ({
  useRunCloudCheck: () => ({ mutateAsync: vi.fn() }),
  waitForCloudCheck: vi.fn(),
}))

vi.mock('@/api/hooks', () => ({ useMe: () => ({ data: { is_admin: true } }) }))
vi.mock('@/api/hooks-alerts', () => ({
  useSettings: () => ({
    isLoading: false,
    data: { values: h.values, secrets_set: { smtp_password: false } },
  }),
  useSaveSettings: () => ({ mutateAsync: h.save, isPending: false }),
  useSendTestAlert: () => ({ mutateAsync: vi.fn(), isPending: false }),
  useIntegrationTest: () => ({ mutateAsync: vi.fn(), isPending: false }),
}))

async function openEmail() {
  const user = userEvent.setup()
  render(
    <MemoryRouter initialEntries={['/?integrations']}>
      <IntegrationsModal />
    </MemoryRouter>,
  )
  await user.click(screen.getByRole('button', { name: /^Email/ }))
  return { user, dialog: screen.getByRole('dialog') }
}

beforeEach(() => {
  h.values = {}
  h.save.mockReset()
  h.save.mockResolvedValue({})
})

describe('Email provider', () => {
  it('asks for a provider first, then fills host, port and security and shows its steps', async () => {
    const { user, dialog } = await openEmail()
    expect(within(dialog).getByText(/Pick your mail provider on the right/)).toBeInTheDocument()
    await pickOption(user, within(dialog).getByLabelText('Provider'), 'fastmail')
    expect(within(dialog).getByLabelText('Host')).toHaveValue('smtp.fastmail.com')
    expect(within(dialog).getByLabelText('Port')).toHaveValue('465')
    expect(within(dialog).getByLabelText('Security')).toHaveAttribute('data-value', 'ssl')
    expect(within(dialog).getByText(/New app password/)).toBeInTheDocument()
    expect(
      within(dialog).getByRole('link', { name: /How to make an app password/ }),
    ).toHaveAttribute('href', 'https://www.fastmail.help/hc/en-us/articles/360058752854')
  })

  it('fills Resend’s fixed user and names the password after what it is', async () => {
    const { user, dialog } = await openEmail()
    await pickOption(user, within(dialog).getByLabelText('Provider'), 'resend')
    expect(within(dialog).getByLabelText('User')).toHaveValue('resend')
    expect(within(dialog).getByLabelText('API key')).toBeInTheDocument()
  })

  it('picks the host from the region for Amazon SES and Mailgun', async () => {
    const { user, dialog } = await openEmail()
    await pickOption(user, within(dialog).getByLabelText('Provider'), 'ses')
    await pickOption(user, within(dialog).getByLabelText('Region'), 'eu-central-1')
    expect(within(dialog).getByLabelText('Host')).toHaveValue(
      'email-smtp.eu-central-1.amazonaws.com',
    )
    await pickOption(user, within(dialog).getByLabelText('Provider'), 'mailgun')
    await pickOption(user, within(dialog).getByLabelText('Region'), 'eu')
    expect(within(dialog).getByLabelText('Host')).toHaveValue('smtp.eu.mailgun.org')
  })

  it('saves the security and provider, and warns when security is None', async () => {
    const { user, dialog } = await openEmail()
    await pickOption(user, within(dialog).getByLabelText('Provider'), 'custom')
    await user.type(within(dialog).getByLabelText('Host'), 'mail.lan')
    await pickOption(user, within(dialog).getByLabelText('Security'), 'none')
    expect(within(dialog).getByText(/travel in plain text/)).toBeInTheDocument()
    await user.click(within(dialog).getAllByRole('button', { name: 'Save' })[0])
    expect(h.save).toHaveBeenCalledWith(
      expect.objectContaining({
        smtp_provider: 'custom',
        smtp_host: 'mail.lan',
        smtp_security: 'none',
      }),
    )
  })

  it('finds the provider of an existing setup and keeps its port’s security', async () => {
    h.values = { smtp_host: 'smtp.gmail.com', smtp_port: '465', alert_email_to: 'me@x.com' }
    const { dialog } = await openEmail()
    expect(within(dialog).getByLabelText('Provider')).toHaveAttribute('data-value', 'gmail')
    expect(within(dialog).getByLabelText('Security')).toHaveAttribute('data-value', 'ssl')
    expect(within(dialog).getByText(/2-Step Verification/)).toBeInTheDocument()
  })

  it('maps hosts and ports the way the server does', () => {
    expect(detectProvider('', 'smtp.eu.mailgun.org')).toBe('mailgun')
    expect(detectProvider('', 'mail.example.com')).toBe('custom')
    expect(detectProvider('postmark', 'whatever')).toBe('postmark')
    expect(detectProvider('', '')).toBe('')
    expect(securityFromPort('465')).toBe('ssl')
    expect(securityFromPort('587')).toBe('starttls')
  })
})
