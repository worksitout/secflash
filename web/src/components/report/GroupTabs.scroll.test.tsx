// Tests for the report's compact sticky tabs: once stuck, picking a tab (also the one already
// open) switches the group and scrolls so the panel's top sits just under the bar, smoothly unless
// reduced motion is asked for; before the bar sticks, a pick doesn't scroll.
// Uses: vitest, @testing-library/react, pages/reports/ReportPage, report/fixtures. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { ReportData } from '@/api/report'
import { ReportBody } from '@/pages/reports/ReportPage'
import full from './fixtures/full.json'

const idle = { mutate: vi.fn(), isPending: false }
vi.mock('@/api/hooks', () => ({
  useStartScan: () => idle,
  useSpeedPages: () => ({ data: undefined }),
  useRecheck: () => idle,
  useSetIssueStatus: () => idle,
  useApps: () => ({ data: [] }),
}))

let intersecting = true
class FakeObserver {
  private cb: IntersectionObserverCallback
  constructor(cb: IntersectionObserverCallback) {
    this.cb = cb
  }
  observe(el: Element) {
    this.cb(
      [{ isIntersecting: intersecting, target: el } as IntersectionObserverEntry],
      this as never,
    )
  }
  disconnect() {}
  unobserve() {}
}

const rect = (top: number, height: number) =>
  ({ top, height, bottom: top + height, left: 0, right: 0, width: 0, x: 0, y: top }) as DOMRect

function show() {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <ReportBody r={full as unknown as ReportData} />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('Report sticky tabs', { timeout: 30000 }, () => {
  let scrollTo: ReturnType<typeof vi.fn>
  beforeEach(() => {
    scrollTo = vi.fn()
    window.scrollTo = scrollTo as unknown as typeof window.scrollTo
    vi.stubGlobal('IntersectionObserver', FakeObserver)
    Object.defineProperty(window, 'scrollY', { value: 2000, configurable: true })
    window.matchMedia = ((q: string) => ({ matches: false, media: q })) as typeof window.matchMedia
    // The bar is 64px tall; every panel starts 300px below the top of the viewport.
    vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function (
      this: HTMLElement,
    ) {
      if (this.hasAttribute('data-report-tabs')) return rect(0, 64)
      if (this.id.startsWith('panel-')) return rect(300, 900)
      return rect(0, 0)
    })
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    vi.restoreAllMocks()
    intersecting = true
  })

  it('scrolls the picked group to just under the stuck bar', async () => {
    intersecting = false // the sentinel above the tabs is off screen: the bar is stuck
    show()
    expect(screen.getAllByRole('tablist')[0]).toHaveAttribute('data-stuck', 'true')
    await userEvent.click(screen.getByRole('tab', { name: /Exposure/ }))
    expect(screen.getByRole('tab', { name: /Exposure/ })).toHaveAttribute('aria-selected', 'true')
    // 2000 scrolled + 300 to the panel − 64 for the bar + 2 of the panel's padding under it.
    expect(scrollTo).toHaveBeenLastCalledWith({ top: 2238, behavior: 'smooth' })
  })

  it('scrolls back when the open tab is picked again', async () => {
    intersecting = false
    show()
    await userEvent.click(screen.getByRole('tab', { name: /Security/ }))
    await userEvent.click(screen.getByRole('tab', { name: /Security/ }))
    expect(scrollTo).toHaveBeenCalledTimes(2)
  })

  it('jumps without animation when reduced motion is asked for', async () => {
    intersecting = false
    window.matchMedia = ((q: string) => ({
      matches: q.includes('reduce'),
      media: q,
    })) as typeof window.matchMedia
    show()
    await userEvent.click(screen.getByRole('tab', { name: /Speed/ }))
    expect(scrollTo).toHaveBeenLastCalledWith({ top: 2238, behavior: 'auto' })
  })

  it('does not scroll before the bar sticks', async () => {
    show()
    await userEvent.click(screen.getByRole('tab', { name: /Exposure/ }))
    expect(scrollTo).not.toHaveBeenCalled()
  })
})
