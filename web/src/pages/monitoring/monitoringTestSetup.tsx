// Shared set-up for the Monitoring area's tests (monitoring*.test.tsx, attackMap.test.tsx): the
// mocked hooks answering from `data`, and open(), which renders the sidebar and every Monitoring
// route at a path. Import it before anything it mocks; call resetMonitoringData in beforeEach.
// Uses: vitest, @testing-library/react, react-router, sonner's Toaster, the Monitoring pages.
// Used by: the Monitoring area's test files.
import { render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router'
import type { FeedRow, MonitoringSetup } from '@/api/hooks-monitoring'
import { RoleContext } from '@/components/AdminOnly'
import { Toaster } from '@/components/ui/sonner'
import ChangesPage from './ChangesPage'
import CoveragePage from './CoveragePage'
import DetectionsPage from './DetectionsPage'
import HeartbeatsPage from './HeartbeatsPage'
import MonitoringLayout, { MonitoringIndex, MonitoringSetupRedirect } from './MonitoringLayout'
import { MonitoringSidebar } from './MonitoringSidebar'
import OverviewPage from './OverviewPage'
import RepoUpdatesPage from './RepoUpdatesPage'
import SchedulesPage from './SchedulesPage'
import ThreatsPage from './ThreatsPage'

export const finish = vi.fn()
export const setExpected = vi.fn(() => Promise.resolve())

vi.mock('@/api/hooks-threats', () => ({
  useThreatSummary: () => ({
    data: {
      affects: 2,
      may_affect: 0,
      watching: 0,
      fixed: 0,
      exploited: 1,
      no_fix: 0,
      packages: { update: 2, no_fix: 0, fixed: 0, update_advisories: 2 },
      inventory_items: 10,
      last_sync_at: null,
      feeds: [],
    },
  }),
  useThreatPackages: () => ({
    data: { pages: [{ total: 0, advisories: 0, items: [] }] },
    isLoading: false,
  }),
  useThreats: () => ({ data: { pages: [{ total: 0, items: [] }] }, isLoading: false }),
}))
vi.mock('@/api/hooks-schedules', () => ({
  useSchedules: () => ({ data: undefined, isLoading: true }),
  useSaveSchedule: () => ({}),
  useSaveUptime: () => ({}),
}))
vi.mock('@/api/hooks-alerts', () => ({ useUnseenCount: () => ({ data: 0 }) }))
vi.mock('@/api/hooks-heartbeats', () => ({
  useHeartbeats: () => ({ data: { ping_base: '', reachable: true, heartbeats: [] } }),
  useCreateHeartbeat: () => ({}),
  useSaveHeartbeat: () => ({}),
  useNewPingAddress: () => ({}),
  useDeleteHeartbeat: () => ({}),
}))
vi.mock('@/api/hooks-monitoring', () => ({
  useMonitorFeed: () => ({ data: data.feed, isLoading: false }),
  useReviews: () => ({ data: [], isError: false }),
  useCodeWatch: () => ({ data: [] }),
  useDriftStatus: () => ({ data: { off: false, last_at: null, unread: [] } }),
  useMonitoringSetup: () => ({ data: data.setup, isLoading: false }),
  useFinishMonitoringSetup: () => ({ mutate: finish, isPending: false }),
}))
const SCOPE_APPS = [
  { id: 1, name: 'shop', project_id: 7, parent_id: null },
  { id: 2, name: 'admin', project_id: 8, parent_id: null },
]
vi.mock('@/api/hooks', () => ({
  useIssue: () => ({ data: undefined, isLoading: false }),
  useApps: () => ({ data: SCOPE_APPS }),
  useHome: () => ({
    data: {
      apps: [
        {
          app: { id: 1, name: 'shop', project_id: 7, url: null, host: null },
          open_issues: { critical: 1, medium: 4, info: 2 },
          uptime: { available: true, healthy: true },
        },
        {
          app: { id: 2, name: 'admin', project_id: 8, url: null, host: null },
          open_issues: { critical: 2, medium: 0, info: 0 },
          uptime: { available: true, healthy: false },
        },
      ],
    },
  }),
}))
vi.mock('@/api/hooks-projects', () => ({
  useProjects: () => ({
    data: [
      { id: 7, name: 'Store' },
      { id: 8, name: 'Tools' },
    ],
  }),
}))
vi.mock('@/api/hooks-cloud', () => ({
  useCloud: () => ({ data: [{ connected: false, findings: [] }] }),
}))
vi.mock('@/api/hooks-servers', () => ({
  useServers: () => ({ data: [{ id: 3, is_local: true, health_at: null }] }),
}))
vi.mock('@/api/expected', () => ({ setIssuesExpected: () => setExpected() }))
vi.mock('@/api/hooks-detections', () => ({
  useDetections: () => ({
    data: { state: { running: false, reason: 'not_set_up', unread: [] }, items: [] },
    isLoading: false,
  }),
}))
vi.mock('./sources', () => ({
  useMonitorSources: () => ({
    ready: true,
    projects: ['Store', 'Tools'],
    apps: [
      { type: 'app', name: 'shop', project: 'Store' },
      { type: 'app', name: 'admin', project: 'Tools' },
    ],
    repos: data.repos,
    servers: [{ type: 'server', name: 'box', project: '' }],
  }),
}))
vi.mock('@/components/UserMenu', () => ({ UserMenu: () => null }))
vi.mock('@/components/CommandBar', () => ({ CommandBarButton: () => null }))

function Where() {
  const { pathname, search } = useLocation()
  return <output data-testid="where">{`${pathname}${search}`}</output>
}

export function open(path: string, admin = true) {
  return render(
    <RoleContext.Provider value={admin}>
      <MemoryRouter initialEntries={[path]}>
        <MonitoringSidebar />
        <Where />
        <Routes>
          <Route path="monitoring" element={<MonitoringLayout />}>
            <Route index element={<MonitoringIndex />} />
            <Route path="overview" element={<OverviewPage />} />
            <Route path="detections" element={<DetectionsPage />} />
            <Route path="changes" element={<ChangesPage />} />
            <Route path="heartbeats" element={<HeartbeatsPage />} />
            <Route path="threats" element={<ThreatsPage />} />
            <Route path="repo-updates" element={<RepoUpdatesPage />} />
            <Route path="coverage" element={<CoveragePage />} />
            <Route path="schedules" element={<SchedulesPage />} />
            <Route path="setup" element={<MonitoringSetupRedirect />} />
          </Route>
        </Routes>
        <Toaster />
      </MemoryRouter>
    </RoleContext.Provider>,
  )
}

export const where = () => screen.getByTestId('where').textContent
export const main = () => screen.getByRole('heading', { level: 1 })
export const rowList = (name: string) => screen.getByRole('list', { name })

export const row = (over: Partial<FeedRow>): FeedRow => ({
  id: 1,
  source: 'issue',
  finding_id: 11,
  change: 'new',
  status: 'open',
  severity: 'critical',
  title: 'Admin panel is public',
  code: 'SF-SEC-101',
  app_id: 1,
  app_name: 'shop',
  project: 'Store',
  repo: '',
  at: new Date(Date.now() - 3_600_000).toISOString(),
  push: false,
  commit: '',
  package: false,
  old_value: '',
  new_value: '',
  ...over,
})

const item = (id: string, title: string, over: Record<string, unknown> = {}) => ({
  id,
  title,
  detail: `${title} detail`,
  done: false,
  href: '/apps',
  admin_only: false,
  optional: false,
  ...over,
})

export const steps = (finished: boolean): MonitoringSetup => ({
  finished,
  steps: [
    {
      id: 'watch',
      title: 'Choose what to watch',
      text: 'Apps and repos.',
      done: true,
      items: [item('apps', 'Apps', { done: true, detail: '2 apps' })],
    },
    {
      id: 'alerts',
      title: 'Choose where alerts go',
      text: 'So you hear.',
      done: false,
      items: [
        item('alert_channels', 'Alert channels', {
          detail: 'No channel connected',
          href: '?integrations',
          admin_only: true,
        }),
      ],
    },
  ],
})

// What the mocked hooks answer; a test sets these before it opens a page.
export const data: {
  feed: FeedRow[]
  setup: MonitoringSetup
  repos: { type: 'repo'; name: string; project: string }[]
} = { feed: [], setup: steps(true), repos: [] }

export function resetMonitoringData() {
  data.feed = []
  data.repos = []
  data.setup = steps(true)
  finish.mockClear()
  setExpected.mockClear()
}
