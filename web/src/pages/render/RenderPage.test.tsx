// Tests for the print page the worker's Chromium opens: it sends the token from the address's
// #part once, in the X-Render-Token header and nowhere else, switches to the light theme, shows the
// customer version or the full report with every finding written out (a large report's picked ones
// only, with the note saying how many are listed by title), and marks <html data-render> ready,
// or error with the reason when the token is refused.
// Uses: vitest, @testing-library/react, pages/render/RenderPage, report fixtures. Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { ReportData } from '@/api/report'
import basics from '@/components/report/fixtures/basics.json'
import RenderPage from './RenderPage'
import customer from './fixtures/customer.json'

const idle = { mutate: vi.fn(), isPending: false }
vi.mock('@/api/hooks', () => ({
  useStartScan: () => idle,
  useSpeedPages: () => ({ data: undefined }),
  useRecheck: () => idle,
  useSetIssueStatus: () => idle,
  useApps: () => ({ data: [] }),
}))

const report = basics as unknown as ReportData
const branding = { name: 'Northwind Security', logo: null, paper: 'a4' } as const
const base = { branding, generated_at: '2026-11-10T09:00:00Z' }
const fetchMock = vi.fn<typeof fetch>()
const root = document.documentElement

function answer(status: number, body: unknown) {
  fetchMock.mockImplementation(() =>
    Promise.resolve(
      new Response(JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json' },
      }),
    ),
  )
}

function show() {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <RenderPage />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

// A whole report is a big DOM for jsdom: give it time on a loaded machine.
const ready = () => waitFor(() => expect(root.dataset.render).toBe('ready'), { timeout: 15000 })
const bodies = () => document.querySelectorAll('[data-finding-body]').length
const rows = () => document.querySelectorAll('[data-finding-row]').length

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
  window.location.hash = '#one-time-token'
  delete root.dataset.render
  delete root.dataset.renderError
  delete root.dataset.theme
})
afterEach(() => vi.unstubAllGlobals())

describe('render page', { timeout: 30000 }, () => {
  it('trades the token once, in a header, and shows the customer version', async () => {
    answer(200, { ...base, variant: 'customer', customer })
    show()
    expect(root.dataset.render).toBeUndefined()
    await ready()
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const request = fetchMock.mock.calls[0][0] as Request
    expect(request.method).toBe('POST')
    expect(new URL(request.url).pathname).toBe('/api/render/report')
    expect(request.url).not.toContain('one-time-token')
    expect(request.headers.get('X-Render-Token')).toBe('one-time-token')
    expect(request.headers.get('X-SecFlash')).toBe('1')
    expect(root.dataset.theme).toBe('light')
    expect(screen.getByRole('heading', { level: 1, name: 'Security test summary' })).toBeVisible()
    expect(document.querySelector('header')).toHaveTextContent('Northwind Security')
    expect(bodies()).toBe(0)
  })

  it('marks an error, with the reason, when the token is refused', async () => {
    answer(404, { detail: 'not found' })
    show()
    await waitFor(() => expect(root.dataset.render).toBe('error'))
    expect(root.dataset.renderError).toBe('not found')
    expect(fetchMock).toHaveBeenCalledTimes(1) // never asked again
    expect(document.body).toHaveTextContent('This page is only used to make a report’s PDF.')
  })

  it('shows the full report with every finding written out', async () => {
    answer(200, { ...base, variant: 'full', report, cut: null })
    show()
    await ready()
    expect(screen.getByRole('heading', { level: 1, name: report.report.title })).toBeVisible()
    expect(document.querySelector('header')).toHaveTextContent('Security report')
    expect(rows()).toBeGreaterThan(0)
    expect(bodies()).toBe(rows())
    expect(screen.queryByRole('note')).toBeNull()
    const css = document.querySelector('[data-pdf] style')?.textContent ?? ''
    expect(css).toContain(report.report.id)
  })

  it('writes out only the picked findings of a large report and says so', async () => {
    const keys = report.groups.flatMap((g) => (g.subgroups ?? []).flatMap((s) => s.rows))
    answer(200, {
      ...base,
      variant: 'full',
      report,
      cut: { keys: keys.slice(0, 2).map((r) => r.key), listed_only: 41 },
    })
    show()
    await ready()
    expect(bodies()).toBe(2)
    expect(rows()).toBeGreaterThan(2)
    expect(screen.getByRole('note')).toHaveTextContent(
      'This PDF writes out the 2 most serious findings in full. The other 41 are listed by title only.',
    )
  })
})
