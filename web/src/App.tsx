// App: providers (react-query, router, toasts), the Desktop-only gate, the "can't reach the
// server" banner and the route table. A suspended install shows SuspendedPage and nothing else.
// Uses: react-router, @tanstack/react-query, pages, RequireAuth, ShellLayout, ApiDownBanner,
// DataRouter (a data router, for useBlocker), MovedAppPage (old app page links), lib/queryClient.
// Old /scans and /apps/:id/scans links redirect to the reports (RenamedScans, MovedAppPage).
// Pages are lazy-loaded per route (React.lazy), so the first screen stays small.
// Used by: src/main.tsx.
import { QueryClientProvider } from '@tanstack/react-query'
import { lazy, Suspense, useEffect } from 'react'
import { Navigate, Route, Routes, useLocation } from 'react-router'
import { onUnauthorized } from '@/api/client'
import { ApiDownBanner } from '@/components/ApiDownBanner'
import { MovedAppPage, RenamedScans } from '@/components/MovedAppPage'
import { DataRouter } from '@/components/DataRouter'
import { ShellLayout } from '@/components/ShellLayout'
import { DemoBanner } from '@/demo/DemoBanner'
import { DesktopGate } from '@/components/DesktopGate'
import { NotFoundPage } from '@/components/NotFound'
import { RequireAuth } from '@/components/RequireAuth'
import { PageSkeleton } from '@/components/skeletons'
import { SuspendedPage } from '@/components/SuspendedPage'
import { Toaster } from '@/components/ui/sonner'
import { PRIVACY_ANCHORS } from '@/pages/app/securitySections'
import { queryClient } from '@/lib/queryClient'
import { useSuspended } from '@/lib/suspended'

// Every page loads when its route is first opened, so the first screen doesn't carry all of them.
const page = <T extends Record<string, unknown>>(load: () => Promise<T>, name: keyof T) =>
  lazy(() => load().then((m) => ({ default: m[name] as React.ComponentType })))

const AlertsPage = lazy(() => import('@/pages/alerts/AlertsPage'))
const InvitePage = lazy(() => import('@/pages/auth/InvitePage'))
const LoginPage = lazy(() => import('@/pages/auth/LoginPage'))
const SetupPage = lazy(() => import('@/pages/auth/SetupPage'))
const HomePage = lazy(() => import('@/pages/home/HomePage'))
const IssuePage = lazy(() => import('@/pages/issues/IssuePage'))
const IssuesPage = lazy(() => import('@/pages/issues/IssuesPage'))
const McpAuthorizePage = lazy(() => import('@/pages/mcp/McpAuthorizePage'))
const DevicePage = lazy(() => import('@/pages/device/DevicePage'))
const ComparePage = lazy(() => import('@/pages/reports/ComparePage'))
const ReportPage = lazy(() => import('@/pages/reports/ReportPage'))
const RenderPage = lazy(() => import('@/pages/render/RenderPage'))
const EmailPage = lazy(() => import('@/pages/app/EmailPage'))
const ExposurePage = lazy(() => import('@/pages/app/ExposurePage'))
const OverviewPage = lazy(() => import('@/pages/app/OverviewPage'))
const SecurityPage = lazy(() => import('@/pages/app/SecurityPage'))
const AppLayout = lazy(() => import('@/pages/app/AppLayout'))
const AppSettingsPage = lazy(() => import('@/pages/app/AppSettingsPage'))
const SpeedPage = lazy(() => import('@/pages/app/SpeedPage'))
const InventoryPage = lazy(() => import('@/pages/app/InventoryPage'))
const UptimePage = lazy(() => import('@/pages/app/UptimePage'))
const VisualsPage = lazy(() => import('@/pages/app/visuals/VisualsPage'))
const AppsPage = lazy(() => import('@/pages/apps/AppsPage'))
const ProjectSettingsPage = lazy(() => import('@/pages/projects/ProjectSettingsPage'))
const ChangesPage = lazy(() => import('@/pages/monitoring/ChangesPage'))
const CoveragePage = lazy(() => import('@/pages/monitoring/CoveragePage'))
const DetectionsPage = lazy(() => import('@/pages/monitoring/DetectionsPage'))
const HeartbeatsPage = lazy(() => import('@/pages/monitoring/HeartbeatsPage'))
const RepoUpdatesPage = lazy(() => import('@/pages/monitoring/RepoUpdatesPage'))
const SchedulesPage = lazy(() => import('@/pages/monitoring/SchedulesPage'))
const ThreatsPage = lazy(() => import('@/pages/monitoring/ThreatsPage'))
const ReportsPage = lazy(() => import('@/pages/reports/ReportsPage'))
const AppReportsPage = page(() => import('@/pages/reports/ReportsPage'), 'AppReportsPage')
const SettingsPage = lazy(() => import('@/pages/settings/SettingsPage'))
const SettingsIndex = page(() => import('@/pages/settings/SettingsPage'), 'SettingsIndex')
const MonitoringOverviewPage = lazy(() => import('@/pages/monitoring/OverviewPage'))
const MonitoringLayout = lazy(() => import('@/pages/monitoring/MonitoringLayout'))
const MonitoringIndex = page(() => import('@/pages/monitoring/MonitoringLayout'), 'MonitoringIndex')
const MonitoringSetupRedirect = page(
  () => import('@/pages/monitoring/MonitoringLayout'),
  'MonitoringSetupRedirect',
)
const DocsPage = page(() => import('@/pages/DocsPage'), 'DocsPage')
const DocsHome = page(() => import('@/pages/docs/DocsHome'), 'DocsHome')
const AgentPromptsPage = page(() => import('@/pages/prompts/AgentPromptsPage'), 'AgentPromptsPage')
const CloudPage = page(() => import('@/pages/cloud/CloudPage'), 'CloudPage')
const ServersPage = page(() => import('@/pages/servers/ServersPage'), 'ServersPage')
const ServerPage = page(() => import('@/pages/servers/ServerPage'), 'ServerPage')
const ProtectionsPage = page(() => import('@/pages/protections/ProtectionsPage'), 'ProtectionsPage')

/** MCP moved into Settings: old /mcp links (alerts, bookmarks) keep their tab and part. */
function MovedMcp() {
  const { search, hash } = useLocation()
  return <Navigate to={`/settings/mcp${search}${hash}`} replace />
}

/** Sites were renamed apps: old /sites/... links land on the same /apps/... page. */
function RenamedSites() {
  const { pathname, search } = useLocation()
  return <Navigate to={pathname.replace(/^\/sites/, '/apps') + search} replace />
}

export default function App() {
  // Any 401 in the app means the session ended: re-check who we are, RequireAuth does the redirect.
  useEffect(() => {
    onUnauthorized(() => void queryClient.invalidateQueries({ queryKey: ['me'] }))
    return () => onUnauthorized(null)
  }, [])
  const suspended = useSuspended()
  if (suspended) return <SuspendedPage />

  return (
    <DesktopGate>
      <QueryClientProvider client={queryClient}>
        {import.meta.env.MODE === 'demo' && <DemoBanner />}
        <ApiDownBanner />
        <DataRouter>
          <Suspense fallback={<PageSkeleton />}>
            <Routes>
              <Route path="/setup" element={<SetupPage />} />
              <Route path="/login" element={<LoginPage />} />
              <Route path="/invite/:token" element={<InvitePage />} />
              {/* The print page the worker's Chromium opens to make a report PDF: no login, a
                one-time token. */}
              <Route path="/render/report" element={<RenderPage />} />
              <Route element={<RequireAuth />}>
                {/* The OAuth consent screen: logged in, but without the sidebar. */}
                <Route path="mcp/authorize" element={<McpAuthorizePage />} />
                {/* Signing in the secflash command or the VS Code add-on: the same. */}
                <Route path="device" element={<DevicePage />} />
                <Route element={<ShellLayout />}>
                  <Route index element={<HomePage />} />
                  <Route path="project-settings" element={<ProjectSettingsPage />} />
                  {/* The Projects list is gone: its old address opens Project settings. */}
                  <Route path="projects" element={<Navigate to="/project-settings" replace />} />
                  <Route path="apps" element={<AppsPage />} />
                  <Route path="apps/:id" element={<AppLayout />}>
                    <Route index element={<Navigate to="overview" replace />} />
                    <Route path="overview" element={<OverviewPage />} />
                    <Route path="reports" element={<AppReportsPage />} />
                    <Route path="visuals" element={<VisualsPage />} />
                    <Route path="scans" element={<MovedAppPage to="reports" />} />
                    <Route path="speed" element={<SpeedPage />} />
                    <Route path="security" element={<SecurityPage />} />
                    <Route path="exposure" element={<ExposurePage />} />
                    <Route path="email" element={<EmailPage />} />
                    <Route path="uptime" element={<UptimePage />} />
                    <Route path="inventory" element={<InventoryPage />} />
                    {/* Old app pages: Privacy and scripts and Code are sections of Security now (the
                      older Privacy and Scripts and cookies too), RE exposure was renamed. */}
                    <Route
                      path="privacy-scripts"
                      element={
                        <MovedAppPage
                          to="security"
                          section="privacy-scripts"
                          keep={PRIVACY_ANCHORS}
                        />
                      }
                    />
                    <Route
                      path="privacy"
                      element={<MovedAppPage to="security" section="privacy-scripts" />}
                    />
                    <Route
                      path="scripts"
                      element={<MovedAppPage to="security" section="scripts" />}
                    />
                    <Route path="code" element={<MovedAppPage to="security" section="code" />} />
                    <Route path="re" element={<MovedAppPage to="exposure" />} />
                    <Route path="settings" element={<AppSettingsPage />} />
                  </Route>
                  <Route path="issues" element={<IssuesPage />} />
                  <Route path="issues/:id" element={<IssuePage />} />
                  <Route path="servers" element={<ServersPage />} />
                  <Route path="cloud" element={<CloudPage />} />
                  <Route path="servers/:id" element={<ServerPage />} />
                  <Route path="protections" element={<ProtectionsPage />} />
                  {/* The Monitoring area: one route per entry in lib/monitoringPages. */}
                  <Route path="monitoring" element={<MonitoringLayout />}>
                    <Route index element={<MonitoringIndex />} />
                    <Route path="overview" element={<MonitoringOverviewPage />} />
                    <Route path="detections" element={<DetectionsPage />} />
                    <Route path="changes" element={<ChangesPage />} />
                    <Route path="heartbeats" element={<HeartbeatsPage />} />
                    <Route path="threats" element={<ThreatsPage />} />
                    <Route path="repo-updates" element={<RepoUpdatesPage />} />
                    <Route path="coverage" element={<CoveragePage />} />
                    <Route path="schedules" element={<SchedulesPage />} />
                    <Route path="setup" element={<MonitoringSetupRedirect />} />
                  </Route>
                  {/* One page per report, live while it runs; old /scans links come here. */}
                  <Route path="reports" element={<ReportsPage />} />
                  <Route path="reports/:id" element={<ReportPage />} />
                  <Route path="reports/:id/compare/:otherId" element={<ComparePage />} />
                  <Route path="scans/*" element={<RenamedScans />} />
                  <Route path="alerts" element={<AlertsPage />} />
                  {/* Activity became "Logs" under Settings. */}
                  <Route path="activity" element={<Navigate to="/settings/logs" replace />} />
                  <Route path="mcp" element={<MovedMcp />} />
                  <Route path="agent-prompts" element={<AgentPromptsPage />} />
                  <Route path="docs" element={<DocsHome />} />
                  <Route path="docs/:pageId" element={<DocsPage />} />
                  <Route path="settings" element={<SettingsIndex />} />
                  <Route path="settings/:section" element={<SettingsPage />} />
                  <Route path="sites/*" element={<RenamedSites />} />
                  <Route path="*" element={<NotFoundPage />} />
                </Route>
              </Route>
            </Routes>
          </Suspense>
        </DataRouter>
        <Toaster />
      </QueryClientProvider>
    </DesktopGate>
  )
}
