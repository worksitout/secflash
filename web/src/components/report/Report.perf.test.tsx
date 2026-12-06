// Load-cost checks for the report with a real-shaped fixture (fixtures/large.json: a 16-check scan
// with made-up names and paths): how many DOM elements the first render makes, that closed finding
// bodies aren't rendered until opened, and how long opening one row and switching a tab take
// (React Profiler), and that printing renders every body. Prints the numbers so a change can be compared before and after.
// Uses: vitest, @testing-library/react, React Profiler, pages/reports/ReportPage.
// Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Profiler, type ProfilerOnRenderCallback } from 'react'
import { MemoryRouter } from 'react-router'
import type { ReportData } from '@/api/report'
import { ReportBody } from '@/pages/reports/ReportPage'
import large from './fixtures/large.json'

const idle = { mutate: vi.fn(), isPending: false }
vi.mock('@/api/hooks', () => ({
  useStartScan: () => idle,
  useRecheck: () => idle,
  useSetIssueStatus: () => idle,
  useApps: () => ({ data: [] }),
  useSpeedPages: () => ({ data: undefined }),
}))

function show(onRender: ProfilerOnRenderCallback) {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <Profiler id="report" onRender={onRender}>
          <ReportBody r={large as unknown as ReportData} />
        </Profiler>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('Report load cost', { timeout: 60000 }, () => {
  it('renders the large report without the closed bodies and re-renders little', async () => {
    const commits: { phase: string; ms: number }[] = []
    const t0 = performance.now()
    show((_id, phase, actual) => commits.push({ phase, ms: actual }))
    const mountMs = performance.now() - t0
    const nodes = document.querySelectorAll('*').length
    const bodies = document.querySelectorAll('[data-finding-body]').length

    commits.length = 0
    const row = screen
      .getAllByRole('button', { expanded: false })
      .find((b) => b.closest('[data-finding-row]'))!
    await userEvent.click(row)
    const openMs = commits.reduce((s, c) => s + c.ms, 0)
    // Only the opened row's body is in the page (printing renders them all on demand).
    expect(document.querySelectorAll('[data-finding-body]').length).toBe(1)
    await userEvent.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())

    commits.length = 0
    await userEvent.click(screen.getByRole('tab', { name: /Speed/ }))
    const tabMs = commits.reduce((s, c) => s + c.ms, 0)

    console.info(
      `[report perf] mount ${mountMs.toFixed(0)} ms, ${nodes} elements, ${bodies} finding bodies in the DOM; open one row ${openMs.toFixed(1)} ms; switch tab ${tabMs.toFixed(1)} ms`,
    )
    expect(bodies).toBe(0)
  })

  it('renders every body while the page prints', () => {
    show(() => {})
    const rows = document.querySelectorAll('[data-finding-row]').length
    act(() => {
      window.dispatchEvent(new Event('beforeprint'))
    })
    expect(document.querySelectorAll('[data-finding-body]').length).toBe(rows)
    act(() => {
      window.dispatchEvent(new Event('afterprint'))
    })
    expect(document.querySelectorAll('[data-finding-body]').length).toBe(0)
  })
})
