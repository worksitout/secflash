// MonitoringLayout: the frame of every /monitoring/* page: the breadcrumb ("Dashboard › Monitoring ›
// <page>", keeping the filters on the way back), the scope picker at the right end of the header
// strip (All projects, one project, one app: ScopeProvider, lib/monitorScope) and the setup wizard
// on an admin's first visit. The scope's project is the main sidebar's switcher's, which
// Monitoring doesn't show: the picker sets it, and every page under it reads the scope.
// MonitoringIndex sends /monitoring to Overview with its filters, MonitoringSetupRedirect sends the
// old /monitoring/setup page to Overview's Setup steps. MonitoringFrame is one page's body: header
// (saying so when the page can't be narrowed to the scope), the filter bar (except on a page that
// isn't a feed; on a page whose views only narrow its list, they are its Show filter) and the
// content. A page's places (Overview's Status and Setup steps, and so on) are entries under it in
// MonitoringSidebar, not tabs here; either way the view is in ?tab=.
// Uses: react-router, TopStrip, PageHeader, FilterBar, ScopeProvider, ScopePicker,
// SetupWizard (FirstVisitWizard), lib/monitorFilters, lib/monitoringPages, lib/monitorScope,
// lib/project.
// Used by: src/App.tsx routes, the Monitoring pages.
import type { ReactNode } from 'react'
import { matchPath, Navigate, Outlet, useLocation } from 'react-router'
import { CrumbsOwned, StripActions, StripCrumbs } from '@/components/TopStrip'
import { PageHeader } from '@/components/PageHeader'
import { carryFilters } from '@/lib/monitorFilters'
import { monitoringPage, monitoringPath } from '@/lib/monitoringPages'
import { useMonitorScope } from '@/lib/monitorScope'
import { ProjectScope, useProject } from '@/lib/project'
import { FilterBar } from './FilterBar'
import { ScopePicker } from './ScopePicker'
import { ScopeProvider } from './ScopeProvider'
import { FirstVisitWizard } from './SetupWizard'
import type { MonitorRow } from './types'
import type { MonitorView } from './useMonitorView'

export function MonitoringIndex() {
  const { search } = useLocation()
  return <Navigate to={{ pathname: 'overview', search }} replace />
}

export function MonitoringSetupRedirect() {
  const { search } = useLocation()
  const params = new URLSearchParams(search)
  params.set('tab', 'setup')
  return <Navigate to={{ pathname: monitoringPath('overview'), search: `?${params}` }} replace />
}

export default function MonitoringLayout() {
  const { pathname, search } = useLocation()
  const page = monitoringPage(matchPath('/monitoring/:page/*', pathname)?.params.page)
  const switcher = useProject()
  return (
    // The picker lists every project's apps, so they are asked for under all projects.
    <ProjectScope projectId={null}>
      <ScopeProvider switcher={switcher}>
        <CrumbsOwned>
          <StripActions>
            <ScopePicker />
          </StripActions>
          {page && (
            <StripCrumbs
              items={[
                { label: 'Dashboard', to: '/' },
                { label: 'Monitoring', to: `${monitoringPath('overview')}${carryFilters(search)}` },
                { label: page.label },
              ]}
            />
          )}
          <Outlet />
        </CrumbsOwned>
        <FirstVisitWizard />
      </ScopeProvider>
    </ProjectScope>
  )
}

/** On a page that can't be narrowed: that it shows everything, while a project or app is picked. */
function useWholeInstallNote(installWide: boolean | undefined): string {
  const { projectId, projectName, appName } = useMonitorScope()
  if (!installWide || projectId === null) return ''
  return `Whole install, not only ${appName || projectName || 'the picked project'}`
}

export function MonitoringFrame({
  view,
  rows = [],
  tabCounts,
  children,
}: {
  view: MonitorView
  /** The page's rows before the filters, for the severity chips' counts. */
  rows?: MonitorRow[]
  /** A count beside a view's name in the Show filter, by view id. */
  tabCounts?: Record<string, number>
  children: ReactNode
}) {
  const { page, tab } = view
  // Overview's Setup steps are the install's own, whatever is picked.
  const note = useWholeInstallNote(page.installWide || (page.id === 'overview' && tab === 'setup'))
  const subtitle = page.subtitle && note ? `${page.subtitle} · ${note}` : note || page.subtitle
  return (
    <div className={page.wide ? undefined : 'max-w-6xl'}>
      <PageHeader title={page.label} subtitle={subtitle} />
      {!page.noFilterBar && <FilterBar view={view} rows={rows} counts={tabCounts} />}
      <div className="space-y-4">{children}</div>
    </div>
  )
}
