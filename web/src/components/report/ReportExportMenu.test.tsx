// Tests for a report's Export menu: both PDF items, Print and the file downloads show; picking a
// PDF asks the server for it; while it is made the item says so, the button is busy and Cancel
// stops it; a finished PDF is a download link with "Make again"; a failed one says so; a refusal
// (the demo's, a full queue) shows as the server worded it; a toast says when a PDF is ready.
// Uses: vitest, @testing-library/react, report/ReportExportMenu. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReportPdf } from '@/api/hooks-pdf'
import { DEMO_REFUSAL } from '@/demo/answer'
import { ReportExportMenu } from './ReportExportMenu'

const make = vi.fn()
const cancel = vi.fn()
let pdfs: ReportPdf[] = []

vi.mock('@/api/hooks-pdf', () => ({
  useReportPdfs: () => ({ data: pdfs }),
  useMakePdf: () => ({ mutate: make, isPending: false }),
  useCancelPdf: () => ({ mutate: cancel, isPending: false }),
  pdfIsOpen: (p?: ReportPdf) => !!p && ['queued', 'running', 'cancelling'].includes(p.status),
}))
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

const pdf = (over: Partial<ReportPdf>): ReportPdf => ({
  id: 7,
  variant: 'full',
  status: 'queued',
  error: '',
  created_at: '2026-11-10T09:00:00Z',
  finished_at: null,
  expires_at: null,
  size: 0,
  file: null,
  ...over,
})

async function open() {
  await userEvent.click(screen.getByRole('button', { name: /Export/ }))
}
const item = (name: string | RegExp) => screen.getByRole('menuitem', { name })

beforeEach(() => {
  pdfs = []
  vi.clearAllMocks()
})

describe('report export menu', () => {
  it('lists both PDFs, Print and the files, and asks the server for a PDF', async () => {
    render(<ReportExportMenu scanId={12} />)
    await open()
    const names = screen.getAllByRole('menuitem').map((el) => el.textContent)
    expect(names).toEqual([
      'PDF (full)',
      'PDF (for customers)',
      'PrintBrowser print window',
      'JSON',
      'CSV (open issues)',
      'Markdown',
    ])
    expect(item('JSON')).toHaveAttribute('href', '/api/reports/12/export?format=json')
    await userEvent.click(item('PDF (for customers)'))
    expect(make).toHaveBeenCalledWith('customer', expect.anything())
  })

  it('shows a PDF being made, with Cancel', async () => {
    pdfs = [pdf({ status: 'running' })]
    render(<ReportExportMenu scanId={12} />)
    expect(screen.getByLabelText('Making a PDF')).toBeInTheDocument()
    await open()
    expect(item(/^PDF \(full\)/)).toHaveTextContent('Being made')
    expect(item(/^PDF \(full\)/)).toHaveAttribute('aria-disabled', 'true')
    // The other version can still be asked for.
    expect(item('PDF (for customers)')).not.toHaveAttribute('aria-disabled')
    await userEvent.click(item('Cancel PDF (full)'))
    expect(cancel).toHaveBeenCalledWith(7, expect.anything())
  })

  it('says a queued PDF waits for the worker', async () => {
    pdfs = [pdf({ status: 'queued', variant: 'customer' })]
    render(<ReportExportMenu scanId={12} />)
    await open()
    expect(item(/^PDF \(for customers\)/)).toHaveTextContent('Waiting for the worker')
  })

  it('offers the finished file, and making it again', async () => {
    pdfs = [pdf({ status: 'done', file: '/api/reports/12/pdf/7/file', size: 900 })]
    render(<ReportExportMenu scanId={12} />)
    expect(screen.queryByLabelText('Making a PDF')).toBeNull()
    await open()
    const link = item(/^PDF \(full\)/)
    expect(link).toHaveAttribute('href', '/api/reports/12/pdf/7/file')
    expect(link).toHaveAttribute('download')
    expect(link).toHaveTextContent('Download')
    await userEvent.click(item('Make PDF (full) again'))
    expect(make).toHaveBeenCalledWith('full', expect.anything())
  })

  it('says a PDF failed and lets you try again', async () => {
    pdfs = [pdf({ status: 'failed', error: 'The worker stopped.' })]
    render(<ReportExportMenu scanId={12} />)
    await open()
    expect(item(/^PDF \(full\)/)).toHaveTextContent('Failed. Try again')
    await userEvent.click(item(/^PDF \(full\)/))
    expect(make).toHaveBeenCalledWith('full', expect.anything())
  })

  it('shows a refusal as the server worded it (the demo changes nothing)', async () => {
    make.mockImplementation((_v, o: { onError: (e: unknown) => void }) =>
      o.onError({ detail: DEMO_REFUSAL }),
    )
    render(<ReportExportMenu scanId={12} />)
    await open()
    await userEvent.click(item('PDF (full)'))
    expect(toast.error).toHaveBeenCalledWith(DEMO_REFUSAL)
  })

  it('tells you when a PDF you waited for is ready, or why it failed', () => {
    pdfs = [pdf({ status: 'running' })]
    const { rerender } = render(<ReportExportMenu scanId={12} />)
    expect(toast.success).not.toHaveBeenCalled()
    pdfs = [pdf({ status: 'done', file: '/api/reports/12/pdf/7/file' })]
    rerender(<ReportExportMenu scanId={12} />)
    expect(toast.success).toHaveBeenCalledWith('PDF (full) is ready', expect.anything())
    pdfs = [pdf({ id: 8, status: 'running' })]
    rerender(<ReportExportMenu scanId={12} />)
    pdfs = [pdf({ id: 8, status: 'failed', error: 'Out of memory.' })]
    rerender(<ReportExportMenu scanId={12} />)
    expect(toast.error).toHaveBeenCalledWith('Out of memory.')
  })

  it('says nothing about a PDF that was already there when the page opened', () => {
    pdfs = [pdf({ status: 'done', file: '/api/reports/12/pdf/7/file' })]
    render(<ReportExportMenu scanId={12} />)
    expect(toast.success).not.toHaveBeenCalled()
  })
})
