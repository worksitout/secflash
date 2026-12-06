// Tests for the report's By control section: one line per control with its checks, open and fixed
// counts and CWE classes (three shown, the rest counted), the CSV link, the evidence pack button
// asking for the "controls" PDF and turning into its download link, and nothing on the PDF's print
// page (no page actions there) or for a report still running. It never promises compliance.
// Uses: vitest, @testing-library/react, report/ByControl, lib/reportActions. Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import type { ControlsView } from '@/api/controls'
import type { ReportData } from '@/api/report'
import { ReportActions } from '@/lib/reportActions'
import { ByControl } from './ByControl'

const VIEW: ControlsView = {
  title: 'NIST SP 800-53 Rev. 5',
  version: '5.2.0',
  cwe_title: 'MITRE CWE',
  cwe_version: '5.0',
  window_days: 30,
  report_id: 'SF-R-0007',
  app: { name: 'Shop', host: 'shop.example' },
  started_at: '2026-11-26T09:14:00Z',
  finished_at: '2026-11-26T09:24:00Z',
  controls: [
    {
      id: 'SC-8',
      name: 'Transmission Confidentiality and Integrity',
      family: 'System and Communications Protection',
      checks: [{ kind: 'headers', label: 'Security headers' }],
      open: 1,
      fixed: 0,
      cwe: [{ id: 319, name: 'Cleartext Transmission of Sensitive Information' }],
      findings: [],
    },
    {
      id: 'SI-10',
      name: 'Information Input Validation',
      family: 'System and Information Integrity',
      checks: [
        { kind: 'code_scan', label: 'Code (GitHub repo)' },
        { kind: 'zap_baseline', label: 'Deep scan (ZAP baseline)' },
      ],
      open: 0,
      fixed: 2,
      cwe: [22, 78, 79, 89, 94].map((id) => ({ id, name: `CWE ${id}` })),
      findings: [],
    },
  ],
  runs: [],
}

const make = { mutate: vi.fn(), isPending: false }
let pdfs: { variant: string; status: string; file: string | null }[] = []
let view: ControlsView | undefined = VIEW
const asked: number[] = []
vi.mock('@/api/controls', async (orig) => ({
  ...(await orig<typeof import('@/api/controls')>()),
  useReportControls: (id: number) => {
    asked.push(id)
    return { data: view }
  },
}))
vi.mock('@/api/hooks-pdf', () => ({
  useReportPdfs: () => ({ data: pdfs }),
  useMakePdf: () => make,
  pdfIsOpen: (p?: { status: string }) =>
    !!p && ['queued', 'running', 'cancelling'].includes(p.status),
}))

const report = (status = 'done') => ({ scan: { id: 7, status } }) as unknown as ReportData

function show(r = report(), onPage = true) {
  return render(
    <ReportActions.Provider value={onPage ? <span /> : null}>
      <ByControl r={r} />
    </ReportActions.Provider>,
  )
}

describe('ByControl', () => {
  beforeEach(() => {
    pdfs = []
    view = VIEW
    asked.length = 0
    make.mutate.mockClear()
  })

  it('lists each control with its checks, counts and weakness classes', () => {
    show()
    const section = screen.getByRole('region', { name: 'By control' })
    expect(
      within(section).getByText(/NIST SP 800-53 Rev\. 5 · CWE 5\.0 · 2 controls touched/),
    ).toBeInTheDocument()
    const rows = within(screen.getByRole('table', { name: 'By control' })).getAllByRole('row')
    expect(rows[0].textContent).toBe(
      'ControlNameChecks that ranFindingsFixed in 30 daysWeakness classes',
    )
    expect(rows[1].textContent).toBe(
      'SC-8Transmission Confidentiality and IntegritySecurity headers1 openNoneCWE-319',
    )
    expect(rows[2].textContent).toContain('Code (GitHub repo), Deep scan (ZAP baseline)')
    expect(rows[2].textContent).toContain('None open2 fixed')
    expect(rows[2].textContent).toContain('CWE-22, CWE-78, CWE-79 +2 more')
    expect(section.textContent).not.toMatch(/complian|certified/i)
  })

  it('downloads the CSV and asks for the evidence pack PDF', () => {
    show()
    expect(screen.getByRole('link', { name: /CSV/ })).toHaveAttribute(
      'href',
      '/api/reports/7/controls?format=csv',
    )
    fireEvent.click(screen.getByRole('button', { name: /Evidence pack, PDF/ }))
    expect(make.mutate).toHaveBeenCalledWith('controls', expect.anything())
  })

  it('shows the PDF being made, then its download link', () => {
    pdfs = [{ variant: 'controls', status: 'running', file: null }]
    const first = show()
    expect(screen.getByRole('button', { name: /Making the evidence pack/ })).toBeDisabled()
    first.unmount()
    pdfs = [{ variant: 'controls', status: 'done', file: '/api/reports/7/pdf/3/file' }]
    show()
    expect(screen.getByRole('link', { name: /Evidence pack, PDF/ })).toHaveAttribute(
      'href',
      '/api/reports/7/pdf/3/file',
    )
  })

  it('stays out of the PDF print page and of a report still running', () => {
    const page = show(report(), false)
    expect(page.container).toBeEmptyDOMElement()
    expect(asked).toEqual([])
    page.unmount()
    expect(show(report('running')).container).toBeEmptyDOMElement()
  })
})
