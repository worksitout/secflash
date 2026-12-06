// Tests for the demo's fake API: known reads answer, writes are refused with one plain message,
// alert "seen" marks pass quietly, unknown reads are a 404, and every read the app makes has a route.
// Uses: vitest, demo/answer, demo/routes. Used by: `pnpm test`.
import { makeAnswer, DEMO_REFUSAL } from './answer'
import { ROUTES } from './routes'
import type { DemoRoutes } from './types'

const url = (path: string) => new URL(path, 'http://demo.test')

const routes = {
  '/api/issues': () => ({ list: true }),
  '/api/issues/{finding_id}': ({ finding_id }: Record<string, string>) => ({ id: finding_id }),
  '/api/mcp-tokens/catalogue': () => ({ literal: true }),
  '/api/mcp-tokens/{token_id}': () => ({ literal: false }),
} as unknown as DemoRoutes

const answer = makeAnswer(routes)

describe('demo answers', () => {
  it('answers a read from its route, with the path values', async () => {
    const res = answer('GET', url('/api/issues/abc'))
    expect(res.status).toBe(200)
    expect(res.headers.get('content-type')).toContain('application/json')
    expect(await res.json()).toEqual({ id: 'abc' })
  })

  it('prefers the exact path over one with a value in it', async () => {
    expect(await answer('GET', url('/api/mcp-tokens/catalogue')).json()).toEqual({ literal: true })
  })

  it('gives a route its query', () => {
    const seen: string[] = []
    const withQuery = makeAnswer({
      '/api/issues': (_: unknown, q: URLSearchParams) => {
        seen.push(q.get('app_id') ?? '')
        return []
      },
    } as unknown as DemoRoutes)
    withQuery('GET', url('/api/issues?app_id=7'))
    expect(seen).toEqual(['7'])
  })

  it('refuses a change and says why', async () => {
    const res = answer('POST', url('/api/scans'))
    expect(res.status).toBe(403)
    expect(await res.json()).toEqual({ detail: DEMO_REFUSAL })
  })

  it('lets alert seen marks through, since pages send those on their own', () => {
    expect(answer('POST', url('/api/alerts/a1/seen')).status).toBe(200)
    expect(answer('POST', url('/api/alerts/seen-all')).status).toBe(200)
  })

  it('says 404 for a read it has no route for', () => {
    expect(answer('GET', url('/api/nothing-here')).status).toBe(404)
  })

  it('has a route for every read the app makes', () => {
    const sources = import.meta.glob(['../**/*.{ts,tsx}', '!../**/*.test.*', '!../api/schema.d.ts'], {
      query: '?raw',
      import: 'default',
      eager: true,
    }) as Record<string, string>
    const paths = new Set<string>()
    for (const text of Object.values(sources))
      for (const m of text.matchAll(/api\.GET\(\s*'([^']+)'/g)) paths.add(m[1])
    expect(paths.size).toBeGreaterThan(50)
    const missing = [...paths].filter((p) => !(p in ROUTES))
    expect(missing).toEqual([])
  })
})
