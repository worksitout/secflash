// RenderPage (/render/report#<token>): the page the worker's Chromium opens to make a report's
// PDF. It has no login. It trades the one-time token in the address's #part (never sent to a
// server, so in no log) for that one report's data, then shows the full report's own print view
// (ReportBody, every finding written out), the customer version or the evidence pack (the report
// by NIST SP 800-53 control), in the light theme. When the
// fonts are in and the page is laid out it sets <html data-render="ready">, or "error" with the
// reason, which is what the worker waits for. A person who opens it gets one plain line.
// Uses: @tanstack/react-query, src/api/render, report/state (printAlways), pages/reports/ReportPage
// (ReportBody), render (PdfFrame, CustomerReport, ControlsPack). Used by: App.tsx,
// worker/jobs/pdf_render.py.
import { useQuery } from '@tanstack/react-query'
import { useEffect } from 'react'
import { type RenderBundle, fetchRenderBundle } from '@/api/render'
import { printAlways } from '@/components/report/state'
import { whereOf } from '@/components/report/ReportHead'
import { longDate } from '@/components/report/util'
import { errorText } from '@/lib/utils'
import { ReportBody } from '@/pages/reports/ReportPage'
import { ControlsPack } from './ControlsPack'
import { CustomerReportPage } from './CustomerReport'
import { PdfFrame } from './PdfFrame'

async function load(): Promise<RenderBundle> {
  const bundle = await fetchRenderBundle(window.location.hash.slice(1))
  // Before the report renders: every finding's body is written out (a large report's worst only).
  if (bundle.variant === 'full') printAlways(bundle.cut?.keys ?? null)
  return bundle
}

/** Tell the worker the page is done: ready once fonts are loaded and the layout has settled. */
function useSignal(bundle: RenderBundle | undefined, error: unknown) {
  useEffect(() => {
    const root = document.documentElement
    if (error) {
      root.dataset.renderError = errorText(error, 'The report could not be loaded.')
      root.dataset.render = 'error'
      return
    }
    if (!bundle) return
    let stopped = false
    const fonts = document.fonts?.ready ?? Promise.resolve()
    // Two frames: the first lays the page out (which asks for the fonts), the second paints it.
    requestAnimationFrame(() =>
      requestAnimationFrame(() => {
        void fonts.then(() => {
          if (!stopped) root.dataset.render = 'ready'
        })
      }),
    )
    return () => {
      stopped = true
    }
  }, [bundle, error])
}

function FullReport({ b }: { b: RenderBundle & { report: NonNullable<RenderBundle['report']> } }) {
  const r = b.report
  const date = longDate(r.report.started_at ?? r.scan.created_at)
  return (
    <PdfFrame
      brand={b.branding}
      kind="Security report"
      footer={[r.report.id, whereOf(r.app), date].filter(Boolean).join(' · ')}
    >
      {b.cut && (
        <p role="note" className="mb-6 rounded-md border border-line bg-raised px-3.5 py-3 text-sm">
          This PDF writes out the {b.cut.keys.length} most serious findings in full. The other{' '}
          {b.cut.listed_only} are listed by title only. See the report in SecFlash for their
          details.
        </p>
      )}
      <ReportBody r={r} />
    </PdfFrame>
  )
}

export default function RenderPage() {
  const q = useQuery({
    queryKey: ['render-bundle'],
    queryFn: load,
    // The token works once: never ask twice.
    retry: false,
    staleTime: Infinity,
    gcTime: Infinity,
    refetchOnReconnect: false,
  })
  useEffect(() => {
    document.documentElement.dataset.theme = 'light'
  }, [])
  useSignal(q.data, q.error)

  const b = q.data
  if (q.isError)
    return (
      <p className="p-8 text-sm text-muted">
        This page is only used to make a report’s PDF. Open the report and pick Export.
      </p>
    )
  if (!b) return null
  if (b.variant === 'customer' && b.customer)
    return <CustomerReportPage c={b.customer} brand={b.branding} />
  if (b.variant === 'controls' && b.controls)
    return <ControlsPack v={b.controls} brand={b.branding} />
  if (b.report) return <FullReport b={{ ...b, report: b.report }} />
  return null
}
