// The demo's route table type: each read the API offers, typed from the API's own schema, so a
// fixture that stops matching the real API fails the typecheck.
// Uses: api/schema. Used by: demo/answer, demo/routes, demo/fixtures.
import type { paths } from '@/api/schema'

type Json<R> = R extends { 200: { content: { 'application/json': infer B } } } ? B : never

/** Every path with a GET that answers JSON. */
export type ReadPath = {
  [P in keyof paths]: paths[P] extends { get: { responses: infer R } }
    ? [Json<R>] extends [never]
      ? never
      : P
    : never
}[keyof paths]

/** What the API answers on GET for one path. */
export type ReadBody<P extends ReadPath> = paths[P] extends { get: { responses: infer R } }
  ? Json<R>
  : never

export type DemoRoutes = {
  [P in ReadPath]?: (params: Record<string, string>, query: URLSearchParams) => ReadBody<P>
}
