// QueryError: what a list or page shows when its data could not be loaded, instead of going blank:
// a line in the error state's colours (red icon and title, see the state map in tokens.css)
// saying what failed and why, and a Retry button. Renders nothing unless the query
// failed with no data to show (a failed background refresh keeps the old data on screen).
// Uses: lib/apiStatus (isUnreachable), lib/utils (errorText), lucide-react, ui/button.
// Used by: the list pages (Home, Apps, Issues, Scans, Alerts, Logs) and the app pages.
import { RotateCw, TriangleAlert } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { isUnreachable } from '@/lib/apiStatus'
import { cn, errorText } from '@/lib/utils'

/** The parts of a react-query result QueryError reads. */
export interface FailedQuery {
  isError?: boolean
  error?: unknown
  data?: unknown
  isFetching?: boolean
  refetch?: () => unknown
}

export function queryFailed(q: FailedQuery | undefined): boolean {
  return !!q?.isError && q.data === undefined
}

export function QueryError({
  query,
  what,
  bare = false,
  className,
}: {
  query: FailedQuery | FailedQuery[]
  /** What failed to load, as in "Could not load the issues". */
  what: string
  /** Inside a card already: no border of its own (no cards inside cards). */
  bare?: boolean
  className?: string
}) {
  const failed = (Array.isArray(query) ? query : [query]).filter(queryFailed)
  if (failed.length === 0) return null
  const err = failed[0].error
  const why = isUnreachable(err)
    ? "SecFlash's server didn't answer. It may be restarting; try again in a moment."
    : errorText(err, 'The server answered with an error.')
  const retrying = failed.some((q) => q.isFetching)
  return (
    <div
      role="status"
      className={cn(
        'flex flex-col items-start gap-3',
        bare ? 'p-5' : 'rounded-lg border border-line px-8 py-8',
        className,
      )}
    >
      <TriangleAlert className="size-5 text-critical" aria-hidden />
      <h2 className="font-heading text-base font-extrabold text-critical-text">
        Could not load {what}
      </h2>
      <p className="max-w-md text-sm text-muted">{why}</p>
      <Button
        variant="secondary"
        size="sm"
        disabled={retrying}
        onClick={() => failed.forEach((q) => void q.refetch?.())}
      >
        <RotateCw /> {retrying ? 'Retrying...' : 'Retry'}
      </Button>
    </div>
  )
}
