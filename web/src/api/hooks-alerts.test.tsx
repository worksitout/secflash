// Tests for the alert hooks: the unseen badge asks for the picked project (like the list), the feed
// pages by offset 25 at a time (a growing limit hit the API's 500 cap after 20 pages), and saving a
// key refreshes what depends on it.
// Uses: vitest, @testing-library/react, @tanstack/react-query, lib/project, hooks-alerts.
// Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, renderHook, waitFor } from '@testing-library/react'
import { ProjectProvider } from '@/lib/project'
import { ALERT_PAGE, useAlertPages, useSaveSettings, useUnseenCount } from './hooks-alerts'

const GET = vi.fn()
const PUT = vi.fn()
vi.mock('./client', () => ({
  api: {
    GET: (...args: unknown[]) => GET(...args),
    PUT: (...args: unknown[]) => PUT(...args),
  },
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

beforeEach(() => {
  GET.mockReset()
  localStorage.setItem('secflash.project', '4')
})
afterEach(() => localStorage.clear())

const page = (from: number, n: number) =>
  Array.from({ length: n }, (_, i) => ({ id: 1000 - from - i, seen_at: null }))

describe('alert hooks', () => {
  it('counts unseen alerts in the picked project', async () => {
    GET.mockResolvedValue({ data: { count: 3 } })
    const { result } = renderHook(() => useUnseenCount(), { wrapper })
    await waitFor(() => expect(result.current.data).toBe(3))
    expect(GET).toHaveBeenCalledWith('/api/alerts/unseen-count', {
      params: { query: { project_id: 4 } },
    })
  })

  it('loads the next page by offset, with the filters, and stops at a short page', async () => {
    GET.mockImplementation(async (_path: string, opts: { params: { query: { offset: number } } }) => {
      const offset = opts.params.query.offset
      return { data: page(offset, offset >= ALERT_PAGE * 21 ? 3 : ALERT_PAGE) }
    })
    const { result } = renderHook(() => useAlertPages({ kind: ['app_down'], unseen: true }), {
      wrapper,
    })
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(1))
    for (let i = 1; i <= 21; i++) {
      await act(() => result.current.fetchNextPage())
    }
    await waitFor(() => expect(result.current.data?.pages).toHaveLength(22))
    const last = GET.mock.calls.at(-1)![1].params.query
    expect(last).toMatchObject({
      kind: ['app_down'],
      unseen: true,
      project_id: 4,
      limit: ALERT_PAGE,
      offset: ALERT_PAGE * 21,
    })
    expect(result.current.hasNextPage).toBe(false)
  })
})

describe('saving a key', () => {
  function save() {
    const qc = new QueryClient()
    const invalidate = vi.spyOn(qc, 'invalidateQueries')
    const { result } = renderHook(() => useSaveSettings(), {
      wrapper: ({ children }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>,
    })
    return { result, invalidate }
  }

  it.each(['cloud', 'monitoring-setup', 'schedules', 'alert-rules'])(
    'refreshes %s, which depend on what is connected',
    async (key) => {
      PUT.mockResolvedValue({ data: {} })
      const { result, invalidate } = save()
      await act(() => result.current.mutateAsync({ hetzner_token: '' }))
      expect(invalidate).toHaveBeenCalledWith({ queryKey: [key] })
    },
  )
})
