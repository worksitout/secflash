// RouteError: what the dashboard shows when a page fails to load or crashes, in place of the
// router's bare "Unexpected Application Error!". A page file that is gone (the install was
// updated while this tab was open) reloads the tab once, then offers Reload; any other error
// shows its message with Reload and a link to Home.
// Uses: react-router (useRouteError), lib/staleBuild, ui/button. Used by: DataRouter.
import { useEffect } from 'react'
import { useRouteError } from 'react-router'
import { Button } from '@/components/ui/button'
import { isStaleBuildError, reloadOnce } from '@/lib/staleBuild'

function messageOf(error: unknown): string {
  if (error instanceof Error) return error.message
  return typeof error === 'string' ? error : 'Unknown error'
}

export function RouteError() {
  const error = useRouteError()
  const message = messageOf(error)
  const stale = isStaleBuildError(message)
  useEffect(() => {
    if (stale) reloadOnce()
  }, [stale])
  return (
    <div className="mx-auto mt-24 flex max-w-xl flex-col items-start gap-3 rounded-lg border border-dashed border-line px-8 py-10">
      <h1 className="font-heading text-2xl font-extrabold">
        {stale ? 'SecFlash was updated' : 'This page hit an error'}
      </h1>
      {stale ? (
        <p className="text-sm text-muted">Reload to load the new version.</p>
      ) : (
        <p className="font-mono text-sm break-words text-muted">{message}</p>
      )}
      <div className="mt-1 flex flex-wrap gap-2">
        <Button onClick={() => window.location.reload()}>Reload</Button>
        <Button asChild variant="secondary">
          <a href={import.meta.env.BASE_URL}>Go to Home</a>
        </Button>
      </div>
    </div>
  )
}
