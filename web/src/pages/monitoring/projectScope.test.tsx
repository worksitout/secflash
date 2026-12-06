// Tests for Monitoring's scope picker and how it relates to the main sidebar's project switcher:
// one project for both. Monitoring starts from the switcher's project, a link's project or app
// wins and is written to the switcher, picking in Monitoring sets both, the scope lives in the URL,
// the picked app is remembered while the switcher stays on its project, and every request inside
// Monitoring carries the scope. Pages outside Monitoring keep following the switcher.
// Uses: vitest, @testing-library/react, @tanstack/react-query, the real data hooks over a fake
// src/api/client, lib/project, lib/monitorScope, MonitoringLayout and its pages, ThreatsLine.
// Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router'
import { useMonitorScope } from '@/lib/monitorScope'
import { ProjectProvider, useProject } from '@/lib/project'
import { optionTexts, pickOption } from '@/test/select'
import MonitoringLayout from './MonitoringLayout'
import OverviewPage from './OverviewPage'
import { ThreatsLine } from './ThreatsLine'
import ThreatsPage from './ThreatsPage'

const MINE = 4
const OTHER = 9

interface Query {
  project_id?: number
  app_id?: number
}
interface Options {
  params?: { query?: Query }
}

const SUMMARY = {
  affects: 0,
  may_affect: 0,
  watching: 0,
  fixed: 0,
  exploited: 0,
  no_fix: 0,
  inventory_items: 5,
  last_sync_at: null,
  feeds: [],
}

const APPS = [
  { id: 1, name: 'shop', repo: 'acme/shop', project_id: OTHER, parent_id: null },
  { id: 2, name: 'blog', repo: null, project_id: OTHER, parent_id: null },
  { id: 3, name: 'intranet', repo: null, project_id: MINE, parent_id: null },
  { id: 5, name: 'pr-12', repo: null, project_id: OTHER, parent_id: 1 },
]

const ANSWERS: Record<string, (q: Query) => unknown> = {
  '/api/apps': (q) => APPS.filter((a) => !q.project_id || a.project_id === q.project_id),
  '/api/projects': () => [
    { id: MINE, name: 'Mine' },
    { id: OTHER, name: 'Other' },
  ],
  '/api/servers': () => [],
  '/api/threats': () => ({ total: 0, items: [] }),
  '/api/threats/packages': () => ({ total: 0, advisories: 0, items: [] }),
  '/api/threats/summary': () => SUMMARY,
  '/api/home': () => ({ apps: [] }),
  '/api/cloud': () => [],
  '/api/monitoring/feed': () => [],
  '/api/monitoring/code': () => [],
  '/api/monitoring/reviews': () => [],
  '/api/detections': () => ({ state: { running: false, reason: 'not_set_up' }, items: [] }),
  '/api/monitoring/setup': () => ({ finished: true, steps: [] }),
}

const GET = vi.fn(async (path: string, options?: Options) => ({
  data: ANSWERS[path]?.(options?.params?.query ?? {}) ?? {},
}))

vi.mock('@/api/client', async (original) => ({
  ...(await original<typeof import('@/api/client')>()),
  api: { GET: (path: string, options?: Options) => GET(path, options) },
  call: async (p: Promise<{ data: unknown }>) => (await p).data,
}))

function Probe() {
  const { pathname, search } = useLocation()
  const scope = useMonitorScope()
  return (
    <>
      <output data-testid="where">{`${pathname}${search}`}</output>
      <output data-testid="project">{String(useProject().projectId)}</output>
      <output data-testid="app">{String(scope.appId)}</output>
      <output data-testid="listed">{scope.projects.length}</output>
    </>
  )
}

function open(path: string) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={client}>
      <ProjectProvider>
        <MemoryRouter initialEntries={[path]}>
          <Routes>
            <Route path="home" element={<ThreatsLine />} />
            <Route path="monitoring" element={<MonitoringLayout />}>
              <Route path="overview" element={<OverviewPage />} />
              <Route path="threats" element={<ThreatsPage />} />
              <Route path="probe" element={<Probe />} />
            </Route>
          </Routes>
        </MemoryRouter>
      </ProjectProvider>
    </QueryClientProvider>,
  )
}

const where = () => screen.getByTestId('where').textContent
const picker = () => screen.getByRole('combobox', { name: 'Scope' })
const switcher = () => localStorage.getItem('secflash.project')
const remembered = () => localStorage.getItem('secflash.monitorApp')
/** The scope each call to a path was made with. */
const asked = (path: string) =>
  GET.mock.calls.filter(([p]) => p === path).map(([, o]) => o?.params?.query ?? {})
const settled = (url: string) => waitFor(() => expect(where()).toBe(url))
/** The picker's lists have loaded. */
const listed = () => waitFor(() => expect(screen.getByTestId('listed')).toHaveTextContent('2'))

beforeEach(() => {
  GET.mockClear()
  localStorage.clear()
})
afterEach(() => localStorage.clear())

describe('the scope picker', () => {
  it('lists All projects, every project and its apps, previews left out', async () => {
    open('/monitoring/probe')
    await listed()
    expect(await optionTexts(userEvent, picker())).toEqual([
      'All projects',
      'Mine',
      'intranet',
      'Other',
      'shop',
      'blog',
    ])
  })

  it('finds an app by its project in the search box', async () => {
    open('/monitoring/probe')
    await listed()
    const user = userEvent.setup()
    await user.click(picker())
    await user.type(screen.getByRole('searchbox'), 'Mine')
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['Mine', 'intranet'])
  })

  it('picks a project: the URL, the scope and the switcher all say it', async () => {
    open('/monitoring/probe')
    await listed()
    await pickOption(userEvent, picker(), 'Other')
    await settled(`/monitoring/probe?project=${OTHER}`)
    expect(screen.getByTestId('project')).toHaveTextContent(String(OTHER))
    expect(screen.getByTestId('app')).toHaveTextContent('null')
    expect(switcher()).toBe(String(OTHER))
    expect(picker()).toHaveTextContent('Other')
  })

  it('picks an app: its project comes with it, and it is remembered', async () => {
    open('/monitoring/probe')
    await listed()
    await pickOption(userEvent, picker(), 'shop')
    await settled(`/monitoring/probe?project=${OTHER}&app=1`)
    expect(screen.getByTestId('app')).toHaveTextContent('1')
    expect(switcher()).toBe(String(OTHER))
    expect(remembered()).toBe(`${OTHER}:1`)
    expect(picker()).toHaveTextContent('shop')
  })

  it('picks All projects: the switcher and the remembered app are cleared with it', async () => {
    localStorage.setItem('secflash.project', String(OTHER))
    localStorage.setItem('secflash.monitorApp', `${OTHER}:1`)
    open(`/monitoring/probe?project=${OTHER}&app=1`)
    await waitFor(() => expect(picker()).toHaveTextContent('shop'))
    await pickOption(userEvent, picker(), 'All projects')
    await settled('/monitoring/probe')
    expect(screen.getByTestId('project')).toHaveTextContent('null')
    expect(switcher()).toBeNull()
    expect(remembered()).toBeNull()
  })
})

describe('Monitoring and the project switcher', () => {
  it('starts from the project the switcher holds, and writes it to the URL', async () => {
    localStorage.setItem('secflash.project', String(MINE))
    open('/monitoring/probe')
    expect(screen.getByTestId('project')).toHaveTextContent(String(MINE))
    await settled(`/monitoring/probe?project=${MINE}`)
    await waitFor(() => expect(picker()).toHaveTextContent('Mine'))
  })

  it('lets a link win, and moves the switcher to the link’s project', async () => {
    localStorage.setItem('secflash.project', String(MINE))
    open(`/monitoring/probe?project=${OTHER}`)
    expect(screen.getByTestId('project')).toHaveTextContent(String(OTHER))
    await waitFor(() => expect(switcher()).toBe(String(OTHER)))
    expect(where()).toBe(`/monitoring/probe?project=${OTHER}`)
  })

  it('reads an app’s project from the app when a link names only the app', async () => {
    open('/monitoring/probe?app=2')
    await settled(`/monitoring/probe?app=2&project=${OTHER}`)
    expect(switcher()).toBe(String(OTHER))
  })

  it('brings the remembered app back while the switcher is still on its project', async () => {
    localStorage.setItem('secflash.project', String(OTHER))
    localStorage.setItem('secflash.monitorApp', `${OTHER}:1`)
    open('/monitoring/probe')
    expect(screen.getByTestId('app')).toHaveTextContent('1')
    await settled(`/monitoring/probe?project=${OTHER}&app=1`)
  })

  it('forgets the remembered app once the switcher has moved to another project', async () => {
    localStorage.setItem('secflash.project', String(MINE))
    localStorage.setItem('secflash.monitorApp', `${OTHER}:1`)
    open('/monitoring/probe')
    expect(screen.getByTestId('app')).toHaveTextContent('null')
    await settled(`/monitoring/probe?project=${MINE}`)
  })

  it('drops a project or app that no longer exists', async () => {
    open('/monitoring/probe?project=77&app=88')
    await settled('/monitoring/probe')
    expect(screen.getByTestId('project')).toHaveTextContent('null')
  })

  it('leaves the rest of the app on the picked project', async () => {
    localStorage.setItem('secflash.project', String(MINE))
    open('/home')
    await waitFor(() => expect(asked('/api/threats/summary')).toEqual([{ project_id: MINE }]))
  })
})

describe('every Monitoring request carries the scope', () => {
  it('asks for the project on Overview', async () => {
    open(`/monitoring/overview?project=${OTHER}`)
    const scope = { project_id: OTHER }
    await waitFor(() => expect(asked('/api/monitoring/code')).toEqual([scope]))
    for (const path of ['/api/home', '/api/threats/summary', '/api/monitoring/feed'])
      await waitFor(() => expect(asked(path)).toEqual([scope]))
  })

  it('asks for the app too, on Overview and Threats', async () => {
    open(`/monitoring/overview?project=${OTHER}&app=1`)
    const scope = { project_id: OTHER, app_id: 1 }
    for (const path of ['/api/threats/summary', '/api/monitoring/feed', '/api/monitoring/code'])
      await waitFor(() => expect(asked(path)).toEqual([scope]))
  })

  it('asks for the app on the threats lists', async () => {
    open(`/monitoring/threats?project=${OTHER}&app=1`)
    await waitFor(() => expect(asked('/api/threats/packages').length).toBeGreaterThan(0))
    for (const query of asked('/api/threats/packages'))
      expect(query).toMatchObject({ project_id: OTHER, app_id: 1 })
  })

  it('asks for everything when nothing is picked', async () => {
    open('/monitoring/overview')
    await waitFor(() => expect(asked('/api/monitoring/feed')).toEqual([{}]))
    await waitFor(() => expect(asked('/api/home')).toEqual([{}]))
  })
})
