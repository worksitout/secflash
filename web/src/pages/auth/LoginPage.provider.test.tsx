// Tests for the login page's Sign in with your provider parts: the button shows only when set up
// and starts the trip with the page to come back to (e.g. the MCP consent page), the callback's
// error is said in words, and after the provider the authenticator code is still asked.
// Uses: vitest, @testing-library/react, LoginPage. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router'
import LoginPage from './LoginPage'

const post = vi.fn()
const get = vi.fn()
const startLogin = vi.fn()
vi.mock('@/api/client', async () => {
  const real = await vi.importActual<typeof import('@/api/client')>('@/api/client')
  return {
    ...real,
    api: { POST: (...a: unknown[]) => post(...a), GET: (...a: unknown[]) => get(...a) },
  }
})
vi.mock('@/api/hooks-oidc', async () => {
  const real = await vi.importActual<typeof import('@/api/hooks-oidc')>('@/api/hooks-oidc')
  return { ...real, startProviderLogin: (next: string) => startLogin(next) }
})

const ok = (data: unknown) => ({ data, response: new Response(null, { status: 200 }) })
let provider = { enabled: true, label: 'Sign in with Google', name: 'Google' }

function show(entry: string | { pathname: string; search?: string; state?: unknown }) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[entry]}>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/mcp/authorize" element={<p>consent page</p>} />
          <Route path="/" element={<p>home</p>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  post.mockReset()
  get.mockReset()
  startLogin.mockReset()
  provider = { enabled: true, label: 'Sign in with Google', name: 'Google' }
  get.mockImplementation((path: string) =>
    Promise.resolve(ok(path === '/api/auth/oidc/public' ? provider : { needs_setup: false })),
  )
})

describe('LoginPage provider button', () => {
  it('shows the button and goes back to the page that sent you', async () => {
    const user = userEvent.setup()
    startLogin.mockResolvedValue(undefined)
    show({ pathname: '/login', state: { from: '/mcp/authorize?client_id=x' } })
    await user.click(await screen.findByRole('button', { name: 'Sign in with Google' }))
    expect(startLogin).toHaveBeenCalledWith('/mcp/authorize?client_id=x')
    // The password form is still there.
    expect(screen.getByLabelText('Password')).toBeInTheDocument()
  })

  it('shows no button when no provider is set up', async () => {
    provider = { enabled: false, label: '', name: '' }
    show('/login')
    expect(await screen.findByLabelText('Password')).toBeInTheDocument()
    await screen.findByRole('button', { name: 'Log in' })
    expect(screen.queryByRole('button', { name: /Sign in with/ })).not.toBeInTheDocument()
  })

  it('says why the provider sign-in came back without a login', async () => {
    show('/login?provider_error=not_linked')
    expect(await screen.findByRole('alert')).toHaveTextContent(
      "This account isn't linked to anyone in SecFlash. Sign in with your password and link it from Account.",
    )
  })
})

describe('LoginPage after the provider', () => {
  it('asks the authenticator code, then goes to next', async () => {
    const user = userEvent.setup()
    post.mockResolvedValue(ok({ id: 1, email: 'me@example.com', is_admin: true }))
    show('/login?provider=code&next=%2Fmcp%2Fauthorize%3Fclient_id%3Dx')
    expect(await screen.findByText(/Signed in with Google/)).toBeInTheDocument()
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument()
    await user.type(screen.getByLabelText('Authenticator code'), '123456')
    await user.click(screen.getByRole('button', { name: 'Log in' }))
    expect(post).toHaveBeenCalledWith('/api/auth/two-factor', { body: { code: '123456' } })
    expect(await screen.findByText('consent page')).toBeInTheDocument()
  })

  it('never goes to another site after the code', async () => {
    const user = userEvent.setup()
    post.mockResolvedValue(ok({ id: 1, email: 'me@example.com', is_admin: true }))
    show('/login?provider=code&next=%2F%2Fevil.example')
    await user.type(await screen.findByLabelText('Authenticator code'), '123456')
    await user.click(screen.getByRole('button', { name: 'Log in' }))
    // returnPath turns //evil.example into Home.
    expect(await screen.findByText('home')).toBeInTheDocument()
  })
})
