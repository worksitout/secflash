// RequireAuth: renders its children only for a logged-in user; a 401 goes to /login (or /setup on a
// fresh install), remembering the page so login can come back to it (e.g. an MCP sign-in).
// A server that can't be reached shows QueryError with Retry. Shares the person's role with the
// pages below it (AdminOnly's RoleContext).
// Uses: hooks.useMe, useSetupState, react-router, QueryError, AdminOnly. Used by: src/App.tsx routes, LoginPage.
import { Navigate, Outlet, useLocation } from 'react-router'
import { ApiError } from '@/api/client'
import { useMe, useSetupState } from '@/api/hooks'
import { RoleContext } from '@/components/AdminOnly'
import { QueryError } from '@/components/QueryError'
import { PageSkeleton } from '@/components/skeletons'

/** The page to return to after login: only a path on this site, never another origin. */
export function returnPath(state: unknown): string {
  const from = (state as { from?: unknown } | null)?.from
  if (typeof from !== 'string' || !from.startsWith('/') || from.startsWith('//')) return '/'
  if (from.startsWith('/\\')) return '/'
  return from
}

export function RequireAuth() {
  const me = useMe()
  const location = useLocation()
  const setup = useSetupState()

  if (me.isError) {
    const unauth = me.error instanceof ApiError && me.error.status === 401
    if (!unauth)
      return (
        <div className="max-w-xl p-8">
          <QueryError query={me} what="your session" />
        </div>
      )
    if (setup.isLoading) return <PageSkeleton />
    if (setup.data?.needs_setup) return <Navigate to="/setup" replace />
    return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />
  }
  if (!me.data)
    return (
      <div className="p-8">
        <PageSkeleton />
      </div>
    )
  return (
    <RoleContext.Provider value={me.data.is_admin}>
      <Outlet />
    </RoleContext.Provider>
  )
}
