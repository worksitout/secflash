// Tests for Settings → Account → Sign in with your provider: hidden when no provider is set up,
// Link starts the trip, Unlink asks first and then removes the link, and what the provider's trip
// came back with is said.
// Uses: vitest, @testing-library/react, ProviderLinkCard. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { ProviderLinkCard } from './ProviderLinkCard'

const get = vi.fn()
const del = vi.fn()
const startLink = vi.fn()
vi.mock('@/api/client', async () => {
  const real = await vi.importActual<typeof import('@/api/client')>('@/api/client')
  return {
    ...real,
    api: { GET: (...a: unknown[]) => get(...a), DELETE: (...a: unknown[]) => del(...a) },
  }
})
vi.mock('@/api/hooks-oidc', async () => {
  const real = await vi.importActual<typeof import('@/api/hooks-oidc')>('@/api/hooks-oidc')
  return { ...real, startProviderLink: () => startLink() }
})

const ok = (data: unknown) => ({ data, response: new Response(null, { status: 200 }) })

function show(me: object, path = '/settings/account') {
  get.mockResolvedValue(ok(me))
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[path]}>
        <ProviderLinkCard />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

const notLinked = {
  enabled: true,
  name: 'Google',
  linked: false,
  linked_at: null,
  last_used_at: null,
}

beforeEach(() => {
  get.mockReset()
  del.mockReset()
  startLink.mockReset()
})

describe('ProviderLinkCard', () => {
  it('shows nothing when no provider is set up', async () => {
    const { container } = show({ ...notLinked, enabled: false, name: '' })
    await vi.waitFor(() => expect(get).toHaveBeenCalledWith('/api/auth/oidc/me'))
    expect(container).toBeEmptyDOMElement()
  })

  it('links through the provider', async () => {
    const user = userEvent.setup()
    startLink.mockResolvedValue(undefined)
    show(notLinked)
    await user.click(await screen.findByRole('button', { name: /Link Google/ }))
    expect(startLink).toHaveBeenCalled()
    expect(screen.getByText(/authenticator code is still asked/)).toBeInTheDocument()
  })

  it('unlinks after asking', async () => {
    const user = userEvent.setup()
    del.mockResolvedValue({ data: undefined, response: new Response(null, { status: 204 }) })
    show({ ...notLinked, linked: true, linked_at: '2026-10-20T10:00:00Z' })
    await user.click(await screen.findByRole('button', { name: /Unlink Google/ }))
    expect(del).not.toHaveBeenCalled()
    await user.click(screen.getByRole('button', { name: 'Unlink' }))
    expect(del).toHaveBeenCalledWith('/api/auth/oidc/link')
  })

  it('says when the provider account belongs to someone else', async () => {
    show(notLinked, '/settings/account?provider_error=taken')
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'That Google account is already linked to someone else in SecFlash.',
    )
  })
})
