// Tests for the suspended state: the API client marks it from the answer's header (and never as
// "can't reach the server"), the page says so plainly, and it clears once the API answers again.
// Uses: vitest, @testing-library/react, api/client, lib/suspended, lib/apiStatus, SuspendedPage.
// Used by: `pnpm test`.
import { act, render, screen } from '@testing-library/react'
import { createApi } from '@/api/client'
import { isApiDown, resetApiStatus } from '@/lib/apiStatus'
import { isSuspended, reportSuspended, SUSPENDED_HEADER } from '@/lib/suspended'
import { RESUME_POLL_MS, SuspendedPage } from './SuspendedPage'

function answer(suspended: boolean) {
  return new Response(JSON.stringify(suspended ? { detail: 'This SecFlash is suspended.' } : {}), {
    status: suspended ? 503 : 200,
    headers: {
      'content-type': 'application/json',
      ...(suspended ? { [SUSPENDED_HEADER]: '1' } : {}),
    },
  })
}

beforeEach(() => {
  resetApiStatus()
  reportSuspended(false)
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('suspended', () => {
  it('the client marks it from the header, not as a server it cannot reach', async () => {
    let suspended = true
    const api = createApi('http://x.test', (async () => answer(suspended)) as typeof fetch)
    await api.GET('/api/apps')
    await api.GET('/api/apps')
    expect(isSuspended()).toBe(true)
    expect(isApiDown()).toBe(false)
    suspended = false
    await api.GET('/api/apps')
    expect(isSuspended()).toBe(false)
  })

  it('a plain 503 is still an outage, never a suspension', async () => {
    const plain = async () => new Response('', { status: 503 })
    const api = createApi('http://x.test', plain as typeof fetch)
    await api.GET('/api/apps')
    await api.GET('/api/apps')
    expect(isSuspended()).toBe(false)
    expect(isApiDown()).toBe(true)
  })

  it('says so, and comes back by itself once resumed', async () => {
    vi.useFakeTimers()
    let suspended = true
    vi.stubGlobal('fetch', async () => answer(suspended))
    reportSuspended(true)
    render(<SuspendedPage />)
    expect(screen.getByRole('heading', { name: 'This SecFlash is suspended' })).toBeInTheDocument()
    await act(() => vi.advanceTimersByTimeAsync(RESUME_POLL_MS))
    expect(isSuspended()).toBe(true)
    suspended = false
    await act(() => vi.advanceTimersByTimeAsync(RESUME_POLL_MS))
    expect(isSuspended()).toBe(false)
  })
})
