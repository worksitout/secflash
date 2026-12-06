// ShellLayout: the logged-in frame. Shows the main sidebar, the settings sidebar inside /settings/*,
// the Monitoring sidebar inside /monitoring/*, or the app sidebar inside /apps/:id/*
// (never two at once). Level-3 pages (/issues/:id, /reports/:id) keep whichever sidebar was
// showing, and the Issues list opened from an app (/issues?app=ID&from=app, an Overview tile)
// shows that app's sidebar.
// Holds the selected project (ProjectProvider) for every page inside it, the Ctrl+K command bar,
// the header strip (TopStripFrame: breadcrumb and page actions), the "report finished" toasts and the Integrations pop-up (opened by ?integrations on any page). The first Tab stop is "Skip to content" (SkipLink), which
// jumps to <main>. Pages are lazy: <main> shows a skeleton while one loads. Uses: react-router, Sidebar, ShellContext, CommandBar, ScanFinishedToasts,
// LiveRegion (SkipLink), IntegrationsModal, OpenOnPinned (the pinned project is picked once per
// session), lib/project, lib/issueFilters (issuesFromApp).
// Used by: src/App.tsx routes.
import { Suspense, useEffect, useState } from 'react'
import { matchPath, Outlet, useLocation } from 'react-router'
import { CommandBarProvider } from '@/components/CommandBar'
import { OpenOnPinned } from '@/components/OpenOnPinned'
import { PageSkeleton } from '@/components/skeletons'
import { ScanFinishedToasts } from '@/components/ScanFinishedToasts'
import { MAIN_ID, SkipLink } from '@/components/LiveRegion'
import { TopStripFrame } from '@/components/TopStrip'
import { ShellContext } from '@/components/ShellContext'
import { AppSidebar, MainSidebar, SettingsSidebar } from '@/components/Sidebar'
import { DocsSidebar } from '@/pages/docs/DocsSidebar'
import { IntegrationsModal } from '@/pages/integrations/IntegrationsModal'
import { MonitoringSidebar } from '@/pages/monitoring/MonitoringSidebar'
import { issuesFromApp } from '@/lib/issueFilters'
import { ProjectProvider } from '@/lib/project'

export function ShellLayout() {
  const { pathname, search } = useLocation()
  const appMatch = matchPath('/apps/:id/*', pathname)
  const fromApp = issuesFromApp(pathname, search)
  const level3 = ['/issues/:id', '/reports/:id'].some((p) => !!matchPath(p, pathname))
  const [kept, setKept] = useState<number | null>(null)

  const inSettings = !!matchPath('/settings/*', pathname)
  const inDocs = !!matchPath('/docs/*', pathname) || !!matchPath('/docs', pathname)
  const inMonitoring = !!matchPath('/monitoring/*', pathname)
  const urlApp = appMatch ? Number(appMatch.params.id) : fromApp
  const appId = urlApp ?? (level3 ? kept : null)

  useEffect(() => {
    setKept(appId)
  }, [appId])

  return (
    <ProjectProvider>
      <OpenOnPinned />
      <ShellContext.Provider
        value={{ appId, level2: inSettings || inDocs || inMonitoring || appId !== null }}
      >
        <CommandBarProvider>
          <ScanFinishedToasts />
          <IntegrationsModal />
          <SkipLink />
          <div className="flex min-h-full">
            {inSettings ? (
              <SettingsSidebar />
            ) : inDocs ? (
              <DocsSidebar />
            ) : inMonitoring ? (
              <MonitoringSidebar />
            ) : appId !== null ? (
              <AppSidebar appId={appId} />
            ) : (
              <MainSidebar />
            )}
            <TopStripFrame>
              <main id={MAIN_ID} tabIndex={-1} className="min-w-0 flex-1 px-10 py-8 outline-none">
                {/* Pages load on first visit; the frame stays and a skeleton fills the page. */}
                <Suspense fallback={<PageSkeleton />}>
                  <Outlet />
                </Suspense>
              </main>
            </TopStripFrame>
          </div>
        </CommandBarProvider>
      </ShellContext.Provider>
    </ProjectProvider>
  )
}
