// NotFound: what an unknown address shows instead of a silent jump to Home. NotFoundPage is the
// catch-all route ("Page not found" with the main places to go); NotFound is the same for an
// unknown issue, report, app or server ID, with a way back to its list. DetailError picks
// between "not found" (404, or an ID that isn't a number) and a load error with Retry.
// Uses: react-router, lucide-react, ui/button, api/client (ApiError), QueryError.
// Used by: App.tsx routes, IssuePage, ReportPage, AppLayout, ServerPage, SettingsPage,
// DocsPage.
import { SearchX } from 'lucide-react'
import { Link, useLocation } from 'react-router'
import { ApiError } from '@/api/client'
import { type FailedQuery, QueryError } from '@/components/QueryError'
import { Button } from '@/components/ui/button'

export interface Way {
  to: string
  label: string
}

export function NotFound({
  title,
  text,
  ways,
}: {
  title: string
  text: React.ReactNode
  /** Where to go instead; the first is the main button. */
  ways: Way[]
}) {
  return (
    <div className="flex max-w-xl flex-col items-start gap-3 rounded-lg border border-dashed border-line px-8 py-10">
      <SearchX className="size-6 text-muted" aria-hidden />
      <h1 className="font-heading text-2xl font-extrabold">{title}</h1>
      <p className="max-w-md text-sm text-muted">{text}</p>
      <div className="mt-1 flex flex-wrap gap-2">
        {ways.map((w, i) => (
          <Button key={w.to} asChild variant={i === 0 ? 'default' : 'secondary'}>
            <Link to={w.to}>{w.label}</Link>
          </Button>
        ))}
      </div>
    </div>
  )
}

/** The catch-all route: an address the dashboard doesn't have. */
export function NotFoundPage() {
  const { pathname } = useLocation()
  return (
    <NotFound
      title="Page not found"
      text={
        <>
          There is no page at <span className="font-mono text-fg">{pathname}</span>. The link may
          be old, or the address mistyped.
        </>
      }
      ways={[
        { to: '/', label: 'Go to Home' },
        { to: '/apps', label: 'Apps' },
        { to: '/issues', label: 'Issues' },
        { to: '/docs', label: 'Docs' },
      ]}
    />
  )
}

/** True when the API said there is no such thing (404) or refused the ID in the URL as not a
 * number (422: /issues/abc asks for /api/issues/NaN). */
export function isNotFound(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 404 || err.status === 422)
}

/** A detail page whose data didn't load: "not found" for a missing ID, else the error and Retry. */
export function DetailError({
  query,
  noun,
  back,
}: {
  query: FailedQuery
  /** "issue", "report", "app", "server". */
  noun: string
  back: Way
}) {
  if (query.isError && !isNotFound(query.error))
    return <QueryError query={query} what={`this ${noun}`} className="max-w-xl" />
  return (
    <NotFound
      title={`${noun[0].toUpperCase()}${noun.slice(1)} not found`}
      text={`This ${noun} doesn't exist, or it was deleted (with its app, perhaps).`}
      ways={[back, { to: '/', label: 'Home' }]}
    />
  )
}
