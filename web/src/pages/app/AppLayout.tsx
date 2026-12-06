// AppLayout: loads the app named in the URL once and hands it to every /apps/:id/* page, and sets
// the header strip's trail back to Overview ("<App> › Overview › <Page>").
// An unknown app shows "App not found".
// Uses: hooks.useApp, react-router Outlet context, Breadcrumb, lib/appPages, NotFound.
// Used by: src/App.tsx routes.
import { matchPath, Outlet, useLocation, useOutletContext, useParams } from 'react-router'
import type { App } from '@/api/types'
import { useApp } from '@/api/hooks'
import { AppBreadcrumb, CrumbsOwned } from '@/components/TopStrip'
import { DetailError } from '@/components/NotFound'
import { PageSkeleton } from '@/components/skeletons'
import { appPageLabel } from '@/lib/appPages'

export function useAppContext() {
  return useOutletContext<App>()
}

export default function AppLayout() {
  const id = Number(useParams().id)
  const app = useApp(id)
  const { pathname } = useLocation()
  const segment = matchPath('/apps/:id/:page/*', pathname)?.params.page
  const page = segment === 'overview' ? null : appPageLabel(segment)
  if (app.isLoading) return <PageSkeleton />
  if (!app.data)
    return <DetailError query={app} noun="app" back={{ to: '/apps', label: 'All apps' }} />
  return (
    <CrumbsOwned>
      <AppBreadcrumb appId={app.data.id} appName={app.data.name} page={page ?? undefined} />
      <Outlet context={app.data} />
    </CrumbsOwned>
  )
}
