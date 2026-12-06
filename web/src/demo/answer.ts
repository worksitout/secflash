// The demo's fake API: turns a request into a Response from the route table, with no network.
// Reads come from demo/routes. Changes are refused with one plain message, except the alert "seen"
// marks, which pages send on their own and shouldn't raise an error.
// Uses: demo/types. Used by: demo/install, tests.
import type { DemoRoutes } from './types'

export const DEMO_REFUSAL =
  'This is a demo, so nothing can be changed. Install SecFlash to do this.'

const QUIET_WRITE = /^\/api\/alerts\/(.+\/seen|seen|seen-all)$/

type Handler = (params: Record<string, string>, query: URLSearchParams) => unknown
type Route = { names: string[]; pattern: RegExp; handler: Handler; literal: boolean }

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })

function compile(path: string, handler: Handler): Route {
  const names: string[] = []
  const source = path.replace(/\{(\w+)\}/g, (_, name: string) => {
    names.push(name)
    return '([^/]+)'
  })
  return { names, pattern: new RegExp(`^${source}$`), handler, literal: names.length === 0 }
}

export function makeAnswer(routes: DemoRoutes) {
  // Exact paths first, so /api/mcp-tokens/catalogue never reads as a token called "catalogue".
  const table = Object.entries(routes)
    .map(([path, handler]) => compile(path, handler as Handler))
    .sort((a, b) => Number(b.literal) - Number(a.literal))

  return function answer(method: string, url: URL): Response {
    if (method !== 'GET' && method !== 'HEAD') {
      return QUIET_WRITE.test(url.pathname) ? json(200, {}) : json(403, { detail: DEMO_REFUSAL })
    }
    for (const route of table) {
      const match = route.pattern.exec(url.pathname)
      if (!match) continue
      const params = Object.fromEntries(
        route.names.map((name, i) => [name, decodeURIComponent(match[i + 1])]),
      )
      return json(200, route.handler(params, url.searchParams))
    }
    return json(404, { detail: 'Not in the demo.' })
  }
}
