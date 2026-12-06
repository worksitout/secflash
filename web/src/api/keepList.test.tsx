// Tests that Load more keeps a list on screen while the longer one loads, and that only a longer
// copy of the same list stands in: another app's, filter's or tab's rows never do. Threats load a
// page at a time by offset.
// Uses: vitest, @testing-library/react, @tanstack/react-query, lib/project, hooks (useScans),
// hooks-threats (useThreats). Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, renderHook, waitFor } from '@testing-library/react'
import { ProjectProvider } from '@/lib/project'
import { useScans } from './hooks'
import { type ThreatState, useThreats } from './hooks-threats'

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

const neverAnswers = () => new Promise(() => {})

beforeEach(() => {
  GET.mockReset()
})

describe('useScans', () => {
  const rows = [{ id: 1, status: 'done' }]

  async function loaded() {
    GET.mockResolvedValueOnce({ data: rows })
    const hook = renderHook(
      ({ appId, limit, check }: { appId?: number; limit: number; check?: string }) =>
        useScans(appId, limit, { check }),
      { wrapper, initialProps: { appId: 1, limit: 25 } as { appId?: number; limit: number; check?: string } },
    )
    await waitFor(() => expect(hook.result.current.data).toEqual(rows))
    GET.mockImplementation(neverAnswers)
    return hook
  }

  it('keeps the rows while Load more fetches', async () => {
    const { result, rerender } = await loaded()
    rerender({ appId: 1, limit: 50 })
    expect(result.current.data).toEqual(rows)
    expect(result.current.isPlaceholderData).toBe(true)
  })

  it('does not show one app’s rows for another', async () => {
    const { result, rerender } = await loaded()
    rerender({ appId: 2, limit: 50 })
    expect(result.current.data).toBeUndefined()
  })

  it('does not show the old rows under a new filter', async () => {
    const { result, rerender } = await loaded()
    rerender({ appId: 1, limit: 25, check: 'tls' })
    expect(result.current.data).toBeUndefined()
  })
})

describe('useThreats', () => {
  const page = { total: 120, offset: 0, items: [{ id: 1 }] }
  const watching: ThreatState[] = ['watching']
  const fixed: ThreatState[] = ['fixed']

  async function loaded() {
    GET.mockResolvedValueOnce({ data: page })
    const hook = renderHook(({ states }: { states: ThreatState[] }) => useThreats(states), {
      wrapper,
      initialProps: { states: watching },
    })
    await waitFor(() => expect(hook.result.current.data?.pages).toEqual([page]))
    GET.mockImplementation(neverAnswers)
    return hook
  }

  it('keeps the rows while Load more fetches the next page', async () => {
    const { result } = await loaded()
    await waitFor(() => expect(result.current.hasNextPage).toBe(true))
    act(() => void result.current.fetchNextPage())
    await waitFor(() => expect(GET).toHaveBeenCalledTimes(2))
    expect(result.current.data?.pages).toEqual([page])
    // The next page is asked for by offset: what is loaded so far.
    expect(GET.mock.calls.at(-1)?.[1].params.query.offset).toBe(1)
  })

  it('does not show one tab’s rows on another', async () => {
    const { result, rerender } = await loaded()
    rerender({ states: fixed })
    expect(result.current.data).toBeUndefined()
  })
})
