// Tests that every paged list asks the API for the viewer's Rows choice (lib/pageSize), keeps
// its own page size while nothing is chosen, and loads again when the choice changes.
// Uses: vitest, @testing-library/react, @tanstack/react-query, lib/project, lib/pageSize, the
// paging hooks (alerts, logs, issues, inventory, threats). Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, renderHook, waitFor } from '@testing-library/react'
import { setPageSize } from '@/lib/pageSize'
import { ProjectProvider } from '@/lib/project'
import { useActivity } from './hooks'
import { useAlertPages } from './hooks-alerts'
import { useDependencies, useServerPackages } from './hooks-inventory'
import { useIssuePages } from './hooks-issues'
import { usePackageAdvisories, useThreatPackages, useThreats } from './hooks-threats'

const GET = vi.fn()
vi.mock('./client', async (original) => ({
  ...(await original<typeof import('./client')>()),
  api: { GET: (...args: unknown[]) => GET(...args) },
  call: async (p: Promise<{ data: unknown }>) => (await p).data,
}))

function wrapper({ children }: { children: React.ReactNode }) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return (
    <QueryClientProvider client={qc}>
      <ProjectProvider>{children}</ProjectProvider>
    </QueryClientProvider>
  )
}

/** The `limit` of the newest request to `path`. */
const limitOf = (path: string) =>
  GET.mock.calls.filter((c) => c[0] === path).at(-1)?.[1].params.query.limit

beforeEach(() => {
  localStorage.clear()
  GET.mockReset()
  GET.mockResolvedValue({ data: { total: 0, items: [] } })
})

const LISTS: [string, string, number, () => unknown][] = [
  ['alerts', '/api/alerts', 25, () => useAlertPages()],
  ['logs', '/api/events', 25, () => useActivity({})],
  ['issues', '/api/issues', 100, () => useIssuePages({})],
  [
    'app packages',
    '/api/apps/{app_id}/inventory/dependencies',
    50,
    () => useDependencies(1, '', 'all'),
  ],
  [
    'server packages',
    '/api/servers/{server_id}/inventory/packages',
    50,
    () => useServerPackages(1, '', 'all'),
  ],
  ['threat packages', '/api/threats/packages', 50, () => useThreatPackages('update')],
  [
    'advisories',
    '/api/threats/packages/advisories',
    50,
    () => usePackageAdvisories('npm', 'x', true),
  ],
  ['threats', '/api/threats', 50, () => useThreats(['watching'])],
]

describe.each(LISTS)('%s', (_name, path, own, useList) => {
  it('asks for its own page size, then for the chosen one', async () => {
    if (path === '/api/alerts' || path === '/api/events') GET.mockResolvedValue({ data: [] })
    renderHook(useList, { wrapper })
    await waitFor(() => expect(limitOf(path)).toBe(own))
    act(() => setPageSize(own === 25 ? 50 : 25))
    await waitFor(() => expect(limitOf(path)).toBe(own === 25 ? 50 : 25))
  })
})
