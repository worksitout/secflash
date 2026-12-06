// Tests for the compare page and the report head's Compare picker. The comparison is built from the
// large report fixture (its open issues spread over the buckets, its group scores as "after"):
// both reports named and linked, scores with their change and the different-checks note, the
// issue columns with counts, the "first N of M" note, speed side by side with lower-is-better
// colours, what wasn't compared, the export links, and the API's reason when it refuses. The
// picker lists the app's other reports with the previous one first and opens the compare page.
// Uses: vitest, @testing-library/react, pages/reports/ComparePage, report/ComparePicker,
// report/fixtures/large.json. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router'
import { ApiError } from '@/api/client'
import type { CompareIssue, ReportCompare } from '@/api/hooks-compare'
import type { Sev } from '@/api/report'
import type { Scan } from '@/api/types'
import { ComparePicker } from '@/components/report/ComparePicker'
import large from '@/components/report/fixtures/large.json'
import ComparePage from './ComparePage'

let compare: { isLoading: boolean; error: unknown; data: ReportCompare | undefined }
let others: { isLoading: boolean; isError: boolean; isSuccess: boolean; data: Scan[] | undefined }
vi.mock('@/api/hooks-compare', () => ({
  useCompare: () => compare,
  useOtherReports: () => others,
}))

const issues: CompareIssue[] = large.open.map((f) => ({
  finding_id: f.id,
  code: f.code,
  check_id: f.check_id,
  title: f.title,
  severity: f.severity as Sev,
  location: f.location,
  status_now: f.status,
}))
const counts = (rows: CompareIssue[], total = rows.length) => ({
  critical: rows.filter((r) => r.severity === 'critical').length,
  medium: rows.filter((r) => r.severity === 'medium').length,
  info: rows.filter((r) => r.severity === 'info').length,
  total,
})
const buckets = {
  new: issues.slice(0, 3),
  came_back: issues.slice(3, 4),
  fixed: issues.slice(4, 10),
  still_open: issues.slice(10, 30),
  ignored: [],
}
const metrics = (score: number, lcp: number) => ({
  score,
  lcp_ms: lcp,
  fcp_ms: 900,
  tbt_ms: 120,
  cls: 0.05,
  si_ms: 1500,
  total_bytes: 900000,
})

const data: ReportCompare = {
  app: { id: large.app.id, name: large.app.name, url: large.app.url },
  before: {
    scan_id: 1,
    report_id: 'SF-R-0001',
    kind_label: 'Full report',
    started_at: '2026-10-17T03:40:00Z',
    finished_at: '2026-10-17T03:58:26Z',
    scores_kept: true,
  },
  after: {
    scan_id: large.scan.id,
    report_id: large.report.id,
    kind_label: large.report.kind_label,
    started_at: large.report.started_at,
    finished_at: large.report.finished_at ?? '2026-10-18T10:19:41Z',
    scores_kept: true,
  },
  scores: {
    overall: { before: 70, after: 76, delta: 6 },
    groups: large.groups.map((g, i) => ({
      key: g.key,
      code: g.key.slice(0, 3).toUpperCase(),
      name: g.name,
      before: (g.score as number) - (i === 0 ? 10 : 0),
      after: g.score as number,
      delta: i === 0 ? 10 : 0,
      same_checks: i !== 0,
    })),
  },
  issues: {
    ...buckets,
    fixed: buckets.fixed,
    counts: {
      new: counts(buckets.new),
      came_back: counts(buckets.came_back),
      fixed: counts(buckets.fixed, 40),
      still_open: counts(buckets.still_open),
      ignored: counts([]),
    },
  },
  speed: {
    pages: [
      {
        page_url: 'https://example-shop.com/checkout',
        device: 'mobile',
        before: metrics(60, 4200),
        after: metrics(74, 3100),
      },
    ],
    only_before: [{ page_url: 'https://example-shop.com/old', device: 'desktop' }],
    only_after: [],
  },
  checks: {
    both: ['Security headers'],
    only_before: ['Deep scan (ZAP baseline)'],
    only_after: [],
    issues_not_compared: 12,
  },
  listed_max: 500,
}

function renderPage(path = `/reports/${large.scan.id}/compare/1`) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/reports/:id/compare/:otherId" element={<ComparePage />} />
        <Route path="/reports/:id" element={<p>report page</p>} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('ComparePage', () => {
  beforeEach(() => {
    compare = { isLoading: false, error: null, data }
  })

  it('names both reports, older first, each linked', () => {
    renderPage()
    expect(screen.getByRole('heading', { name: 'Compare reports' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Report #1' })).toHaveAttribute('href', '/reports/1')
    expect(screen.getAllByRole('link', { name: `Report #${large.scan.id}` })[0]).toHaveAttribute(
      'href',
      `/reports/${large.scan.id}`,
    )
    const head = screen.getByText('Before', { selector: 'div' }).parentElement!
    expect(within(head).getByText('Report #1')).toBeInTheDocument()
  })

  it('shows scores with their change and says when the checks differ', () => {
    renderPage()
    const overall = document.querySelector('[data-score-row="Overall"]') as HTMLElement
    expect(within(overall).getByText('+6')).toBeInTheDocument()
    const first = document.querySelector(
      `[data-score-row="${large.groups[0].name}"]`,
    ) as HTMLElement
    expect(within(first).getByText('+10')).toBeInTheDocument()
    expect(within(first).getByText(/Different checks ran/)).toBeInTheDocument()
    const second = document.querySelector(
      `[data-score-row="${large.groups[1].name}"]`,
    ) as HTMLElement
    expect(within(second).getByText('no change')).toBeInTheDocument()
    expect(within(second).queryByText(/Different checks ran/)).toBeNull()
  })

  it('lists the issues per bucket, linked to their issue pages', () => {
    renderPage()
    const neu = document.querySelector('[data-bucket="new"]') as HTMLElement
    expect(within(neu).getByRole('heading', { name: /New/ })).toHaveTextContent('3')
    const first = issues[0]
    expect(within(neu).getByRole('link', { name: new RegExp(first.title) })).toHaveAttribute(
      'href',
      `/issues/${first.finding_id}`,
    )
    const fixed = document.querySelector('[data-bucket="fixed"]') as HTMLElement
    expect(within(fixed).getByText(/first 6 of 40 listed/)).toBeInTheDocument()
    const still = document.querySelector('[data-bucket="still_open"]') as HTMLElement
    expect(within(still).getAllByRole('listitem')).toHaveLength(20)
    expect(screen.getByText('Nothing ignored or marked expected in between.')).toBeInTheDocument()
  })

  it('compares speed side by side, lower times in green', () => {
    renderPage()
    const row = document.querySelector('[data-speed-row]') as HTMLElement
    expect(within(row).getByText('/checkout')).toBeInTheDocument()
    expect(within(row).getByText('60 → 74')).toBeInTheDocument()
    expect(within(row).getByText('4200 ms → 3100 ms')).toBeInTheDocument()
    expect(within(row).getByText('-1100').closest('[data-better]')).toHaveAttribute(
      'data-better',
      'true',
    )
    expect(screen.getByText(/1 page measurement was in only one report/)).toBeInTheDocument()
  })

  it('says what was not compared and offers the exports', async () => {
    renderPage()
    expect(screen.getByText(/Only in report #1:/)).toHaveTextContent('Deep scan (ZAP baseline)')
    expect(screen.getByText(/12 open issues from those checks are left out/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /Export/ }))
    expect(await screen.findByRole('menuitem', { name: 'Markdown' })).toHaveAttribute(
      'href',
      `/api/reports/${large.scan.id}/compare/1/export?format=markdown`,
    )
  })

  it('shows the reason when the API refuses', () => {
    compare = {
      isLoading: false,
      error: new ApiError(400, 'both reports must be of the same app'),
      data: undefined,
    }
    renderPage()
    expect(screen.getByText('Can’t compare these reports')).toBeInTheDocument()
    expect(screen.getByText('both reports must be of the same app')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Back to the report' })).toHaveAttribute(
      'href',
      `/reports/${large.scan.id}`,
    )
  })
})

const scan = (id: number, kind = 'full') =>
  ({ id, kind, created_at: '2026-10-10T10:00:00Z', finished_at: '2026-10-10T10:05:00Z' }) as Scan

describe('ComparePicker', () => {
  it('lists the other reports, previous first, and opens the compare page', async () => {
    others = {
      isLoading: false,
      isError: false,
      isSuccess: true,
      data: [scan(9), scan(7, 'custom'), scan(5)],
    }
    render(
      <MemoryRouter initialEntries={['/reports/8']}>
        <Routes>
          <Route
            path="/reports/:id"
            element={<ComparePicker appId={1} scanId={8} previousId={7} />}
          />
          <Route path="/reports/:id/compare/:otherId" element={<p>compare page</p>} />
        </Routes>
      </MemoryRouter>,
    )
    await userEvent.click(screen.getByRole('button', { name: /Compare/ }))
    const items = await screen.findAllByRole('menuitem')
    expect(items.map((i) => i.textContent)).toEqual([
      expect.stringMatching(/#7.*Custom report.*Previous/),
      expect.stringMatching(/#9.*Full report/),
      expect.stringMatching(/#5/),
    ])
    await userEvent.click(items[0])
    expect(await screen.findByText('compare page')).toBeInTheDocument()
  })

  it('says when there is nothing to compare with', async () => {
    others = { isLoading: false, isError: false, isSuccess: true, data: [] }
    render(
      <MemoryRouter>
        <ComparePicker appId={1} scanId={8} previousId={null} />
      </MemoryRouter>,
    )
    await userEvent.click(screen.getByRole('button', { name: /Compare/ }))
    expect(await screen.findByText('No other finished report of this app yet.')).toBeInTheDocument()
  })
})
