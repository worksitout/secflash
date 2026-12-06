// Tests for the API client: X-SecFlash on every change, none on reads, 401 handler, error unwrap,
// and network failures reported to lib/apiStatus.
// Uses: vitest, src/api/client.ts, lib/apiStatus. Used by: `pnpm test`.
import { isApiDown, resetApiStatus } from '@/lib/apiStatus'
import { ApiError, call, createApi, onUnauthorized } from './client'

function fakeFetch(status: number, body: unknown) {
  const seen: Request[] = []
  const impl = async (input: Request) => {
    seen.push(input)
    return new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    })
  }
  return { seen, impl: impl as unknown as typeof fetch }
}

describe('api client', () => {
  it('sends X-SecFlash on POST but not on GET', async () => {
    const f = fakeFetch(200, { needs_setup: false })
    const api = createApi('http://x.test', f.impl)
    await api.GET('/api/auth/setup')
    await api.POST('/api/auth/logout')
    expect(f.seen[0].headers.get('X-SecFlash')).toBeNull()
    expect(f.seen[1].headers.get('X-SecFlash')).toBe('1')
  })

  it('uses the fetch in place when a request is made, so the demo can answer', async () => {
    const api = createApi('http://x.test')
    const f = fakeFetch(200, { needs_setup: false })
    vi.stubGlobal('fetch', f.impl)
    await api.GET('/api/auth/setup')
    vi.unstubAllGlobals()
    expect(f.seen).toHaveLength(1)
  })

  it('calls the unauthorized handler on 401, except for login answers', async () => {
    const handler = vi.fn()
    onUnauthorized(handler)
    const f = fakeFetch(401, { detail: 'not logged in' })
    const api = createApi('http://x.test', f.impl)
    await api.GET('/api/apps')
    expect(handler).toHaveBeenCalledTimes(1)
    await api.POST('/api/auth/login', { body: { email: 'a@b.co', password: 'x' } })
    expect(handler).toHaveBeenCalledTimes(1)
    onUnauthorized(null)
  })

  it('call() throws an ApiError with the server detail', async () => {
    const f = fakeFetch(422, { detail: "can't add this app: private address" })
    const api = createApi('http://x.test', f.impl)
    await expect(
      call(api.POST('/api/apps', { body: { url: 'http://10.0.0.1', name: '' } })),
    ).rejects.toMatchObject({ status: 422, message: "can't add this app: private address" })
    expect(new ApiError(500, undefined).message).toBe('request failed (500)')
  })

  it('reports network failures and gateway errors as the API being down, answers as up', async () => {
    resetApiStatus()
    const broken = (async () => {
      throw new TypeError('Failed to fetch')
    }) as unknown as typeof fetch
    const api = createApi('http://x.test', broken)
    await expect(api.GET('/api/apps')).rejects.toThrow('Failed to fetch')
    await expect(api.GET('/api/apps')).rejects.toThrow('Failed to fetch')
    expect(isApiDown()).toBe(true)
    await createApi('http://x.test', fakeFetch(200, []).impl).GET('/api/apps')
    expect(isApiDown()).toBe(false)
    const gateway = createApi('http://x.test', fakeFetch(502, {}).impl)
    await gateway.GET('/api/apps')
    await gateway.GET('/api/apps')
    expect(isApiDown()).toBe(true)
    resetApiStatus()
  })
})
