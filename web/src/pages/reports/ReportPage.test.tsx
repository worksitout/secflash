// Tests for the report page as the one page of a run: a running report fills in live (the
// progress head with each check's state and Cancel, only the finished groups, no overview), the
// report is fetched again when a check ends, and the progress head turns into the normal report
// head without a reload when the run finishes; Run details shows each check (status, time,
// error, Run again) with Retry, Delete and the Logs link; a run where no check finished shows
// what happened with Retry and Delete; a queued one says its place in the queue and rough wait.
// Uses: vitest, @testing-library/react, pages/reports/ReportPage, report/fixtures/basics.json.
// Used by: `pnpm test`.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router'
import type { ReportData } from '@/api/report'
import type { ScanDetail, ScanJob } from '@/api/types'
import basics from '@/components/report/fixtures/basics.json'
import ReportPage from './ReportPage'

const finished = basics as unknown as ReportData
const refetch = vi.fn()
let report: { isLoading: boolean; error: unknown; data: ReportData | undefined }
let scan: { isLoading: boolean; error: unknown; data: ScanDetail | undefined }

const idle = { mutate: vi.fn(), isPending: false }
vi.mock('@/api/hooks', () => ({
  useReport: () => ({ ...report, refetch }),
  useScan: () => scan,
  useStartScan: () => idle,
  useSpeedPages: () => ({ data: undefined }),
  useRecheck: () => idle,
  useSetIssueStatus: () => idle,
  useApps: () => ({ data: [] }),
  useRefreshAll: () => () => undefined,
}))
// The Export menu's PDF list (its own tests are in report/ReportExportMenu.test.tsx).
vi.mock('@/api/hooks-pdf', () => ({
  useReportPdfs: () => ({ data: [] }),
  useMakePdf: () => idle,
  useCancelPdf: () => idle,
  pdfIsOpen: () => false,
}))

const job = (kind: string, label: string, status: string, extra: Partial<ScanJob> = {}) => ({
  kind,
  label,
  status,
  attempts: 1,
  last_error: '',
  created_at: '2026-10-18T12:18:30Z',
  started_at: status === 'queued' ? null : '2026-10-18T12:18:31Z',
  finished_at: status === 'done' || status === 'failed' ? '2026-10-18T12:19:01Z' : null,
  ...extra,
})

const runOf = (status: string, jobs: ScanJob[], summary: Record<string, unknown> = {}) =>
  ({ ...finished.scan, status, finished_at: null, summary, jobs }) as unknown as ScanDetail

/** The report while only headers and tls have finished: Security is done, Email isn't. */
const live = {
  ...finished,
  scan: { ...finished.scan, status: 'running', finished_at: null },
  groups: finished.groups.filter((g) => g.key === 'security'),
  ran: finished.ran.slice(0, 2),
  not_checked: [],
  changes: null,
} as unknown as ReportData

const sixJobs = (rest: string) => [
  job('headers', 'Security headers', 'done'),
  job('tls', 'Certificate and domain expiry', 'done'),
  job('email_dns', 'Email domain (SPF, DKIM, DMARC)', rest),
  job('waf_present', 'Web firewall in front?', rest === 'running' ? 'queued' : rest),
  job('lookalike', 'Lookalike domains', rest === 'running' ? 'queued' : rest),
  job('attack_surface', 'Attack surface (subdomains, ports)', rest === 'running' ? 'queued' : rest),
]

let client: QueryClient

function page() {
  return (
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/reports/1']}>
        <Routes>
          <Route path="/reports/:id" element={<ReportPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>
  )
}

beforeEach(() => {
  refetch.mockClear()
  client = new QueryClient()
})

describe('report page', { timeout: 30000 }, () => {
  it('fills in live while running, then turns into the full report without a reload', () => {
    report = { isLoading: false, error: null, data: live }
    scan = { isLoading: false, error: null, data: runOf('running', sixJobs('running')) }
    const { rerender } = render(page())

    // The progress head: title, each check's state, the count, Cancel.
    expect(screen.getByRole('heading', { level: 1, name: 'Report in progress' })).toBeVisible()
    const progress = screen.getByTestId('run-progress')
    expect(progress).toHaveTextContent('2 of 6 checks finished')
    const checks = within(within(progress).getByRole('list', { name: 'Checks' }))
    expect(checks.getByText('Security headers').closest('li')).toHaveTextContent(': done')
    expect(checks.getByText('Email domain (SPF, DKIM, DMARC)').closest('li')).toHaveTextContent(
      ': running',
    )
    expect(checks.getByText('Lookalike domains').closest('li')).toHaveTextContent(': queued')
    expect(screen.getByRole('button', { name: /Cancel/ })).toBeInTheDocument()
    // Only the finished group, and none of the finished report's parts yet.
    expect(document.getElementById('panel-security')).not.toBeNull()
    expect(document.getElementById('panel-email')).toBeNull()
    expect(screen.queryByRole('button', { name: /Export/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /Run details/ })).toBeNull()
    expect(refetch).not.toHaveBeenCalled()

    // Every check ends: the report is fetched again once.
    scan = { isLoading: false, error: null, data: runOf('done', sixJobs('done')) }
    rerender(page())
    expect(refetch).toHaveBeenCalledTimes(1)
    rerender(page())
    expect(refetch).toHaveBeenCalledTimes(1)

    // The new report arrives: the normal head, no progress, the full report.
    report = { isLoading: false, error: null, data: finished }
    rerender(page())
    expect(screen.queryByTestId('run-progress')).toBeNull()
    expect(screen.getByRole('heading', { level: 1, name: finished.report.title })).toBeVisible()
    expect(screen.getByRole('button', { name: /Run details/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Export/ })).toBeInTheDocument()
    expect(document.getElementById('panel-email')).not.toBeNull()
  })

  it('says where a queued report is in the queue, and roughly how long', () => {
    report = { isLoading: false, error: null, data: { ...live, groups: [], ran: [] } }
    const queued = {
      ...runOf('queued', sixJobs('queued')),
      started_at: null,
      queue_position: 3,
      eta_seconds: 340,
    }
    scan = { isLoading: false, error: null, data: queued }
    const { rerender } = render(page())
    expect(screen.getByRole('heading', { level: 1, name: 'Report queued' })).toBeVisible()
    expect(screen.getByTestId('run-progress')).toHaveTextContent(
      '3rd in queue, done in about 6 min.',
    )

    // No history to estimate from: only the place.
    scan = { isLoading: false, error: null, data: { ...queued, eta_seconds: null } }
    rerender(page())
    expect(screen.getByTestId('run-progress')).toHaveTextContent('3rd in queue.')
  })

  it('shows each check behind Run details, with Run again, Retry, Delete and the logs', async () => {
    const user = userEvent.setup()
    const jobs = [
      job('headers', 'Security headers', 'done'),
      job('tls', 'Certificate and domain expiry', 'failed', {
        attempts: 2,
        last_error: 'TimeoutError: the host took too long\nTraceback (most recent call last): ...',
      }),
    ]
    const run = {
      ...runOf('done', jobs, {
        failed_checks: ['tls'],
        checks: { headers: { new: 2, fixed: 1, came_back: 0, still_open: 3 } },
      }),
      finished_at: '2026-10-18T12:21:46Z',
    }
    report = { isLoading: false, error: null, data: finished }
    scan = { isLoading: false, error: null, data: run }
    render(page())

    await user.click(screen.getByRole('button', { name: /Run details/ }))
    const dialog = await screen.findByRole('dialog', { name: 'Run details' })
    const d = within(dialog)
    const rows = d.getAllByRole('row')
    expect(rows[1]).toHaveTextContent('Security headers')
    expect(rows[1]).toHaveTextContent('2 new, 1 fixed')
    expect(rows[1]).toHaveTextContent('30 s')
    expect(rows[2]).toHaveTextContent('TimeoutError: the host took too long')
    expect(rows[2]).not.toHaveTextContent('Traceback')
    await user.click(d.getByRole('button', { name: 'Run Certificate and domain expiry again' }))
    expect(idle.mutate).toHaveBeenCalledWith({ appId: 1, kinds: ['tls'] }, expect.anything())
    expect(d.getByRole('button', { name: /Retry/ })).toBeInTheDocument()
    expect(d.getByRole('button', { name: /Delete/ })).toBeInTheDocument()
    expect(d.getByRole('link', { name: 'Logs of this app' })).toHaveAttribute(
      'href',
      '/settings/logs?type=scans&app=1',
    )
  })

  it('shows what happened when no check finished, with Retry and Delete', () => {
    const empty = {
      ...finished,
      scan: { ...finished.scan, status: 'cancelled' },
      groups: [],
      ran: [],
      compact_rows: [],
    } as unknown as ReportData
    report = { isLoading: false, error: null, data: empty }
    scan = {
      isLoading: false,
      error: null,
      data: runOf('cancelled', [
        job('headers', 'Security headers', 'cancelled'),
        job('tls', 'Certificate and domain expiry', 'cancelled'),
      ]),
    }
    render(page())
    expect(screen.getByRole('heading', { level: 1, name: 'No results' })).toBeVisible()
    expect(screen.getByText(/cancelled before any check finished/)).toBeInTheDocument()
    expect(
      screen.getByText('Didn’t run: Security headers, Certificate and domain expiry.'),
    ).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Retry/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Delete/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Run details/ })).toBeInTheDocument()
  })
})
