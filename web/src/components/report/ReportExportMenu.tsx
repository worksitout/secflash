// A finished report's Export menu: "PDF (full)" and "PDF (for customers)", Print (the browser's
// print window, as before), then the JSON, CSV and Markdown downloads. Picking a PDF asks the
// server to make the file (a job in the worker, nothing is built here); while it waits or renders
// the item says so, the button shows a spinner and a Cancel line sits under the item; once the file
// is there the item is its download link (kept for a day) with "Make again" under it. A toast says
// when a PDF is ready or why it failed.
// Uses: hooks-pdf, ExportMenu, report/state (printReport), sonner, lib/utils.
// Used by: pages/reports/ReportPage.
import { useEffect, useRef } from 'react'
import { toast } from 'sonner'
import {
  type PdfVariant,
  type ReportPdf,
  pdfIsOpen,
  useCancelPdf,
  useMakePdf,
  useReportPdfs,
} from '@/api/hooks-pdf'
import { type ExportAction, ExportMenu } from '@/components/ExportMenu'
import { errorText } from '@/lib/utils'
import { printReport } from './state'

const NAMES: [PdfVariant, string][] = [
  ['full', 'PDF (full)'],
  ['customer', 'PDF (for customers)'],
]
const WAITING: Record<string, string> = {
  queued: 'Waiting for the worker',
  running: 'Being made',
  cancelling: 'Stopping',
}
// The evidence pack is asked for in the report's By control section, but announced here too.
const nameOf = (variant: PdfVariant) =>
  variant === 'controls' ? 'Evidence pack' : (NAMES.find(([v]) => v === variant)?.[1] ?? 'PDF')

/** Tell the person when a PDF they were waiting for is ready or has failed. */
function useAnnounce(pdfs: ReportPdf[]) {
  const before = useRef(new Map<number, string>())
  useEffect(() => {
    for (const pdf of pdfs) {
      const was = before.current.get(pdf.id)
      before.current.set(pdf.id, pdf.status)
      if (!was || was === pdf.status) continue
      const file = pdf.file
      if (pdf.status === 'done' && file)
        toast.success(`${nameOf(pdf.variant)} is ready`, {
          action: { label: 'Download', onClick: () => window.location.assign(file) },
        })
      else if (pdf.status === 'failed')
        toast.error(pdf.error || `${nameOf(pdf.variant)} couldn’t be made`)
    }
  }, [pdfs])
}

/** The PDF items, and whether one is being made. */
function usePdfActions(scanId: number): { actions: ExportAction[]; busy: boolean } {
  const pdfs = useReportPdfs(scanId).data ?? []
  const make = useMakePdf(scanId)
  const cancel = useCancelPdf(scanId)
  useAnnounce(pdfs)
  const onError = (e: unknown) => toast.error(errorText(e))
  const ask = (variant: PdfVariant) => () => make.mutate(variant, { onError })

  const actions = NAMES.flatMap(([variant, label]): ExportAction[] => {
    const pdf = pdfs.find((p) => p.variant === variant)
    if (pdf && pdfIsOpen(pdf)) {
      const waiting: ExportAction = { label, hint: WAITING[pdf.status], busy: true }
      if (pdf.status === 'cancelling') return [waiting]
      const stop = () => cancel.mutate(pdf.id, { onError })
      return [waiting, { label: `Cancel ${label}`, quiet: true, onSelect: stop }]
    }
    if (pdf?.file)
      return [
        { label, hint: 'Download', href: pdf.file },
        { label: `Make ${label} again`, quiet: true, onSelect: ask(variant) },
      ]
    const hint = pdf?.status === 'failed' ? 'Failed. Try again' : undefined
    return [{ label, hint, onSelect: ask(variant) }]
  })
  return { actions, busy: pdfs.some(pdfIsOpen) || make.isPending }
}

export function ReportExportMenu({ scanId }: { scanId: number }) {
  const { actions, busy } = usePdfActions(scanId)
  const file = (format: string) => `/api/reports/${scanId}/export?format=${format}`
  return (
    <ExportMenu
      busy={busy}
      actions={[
        ...actions,
        { label: 'Print', hint: 'Browser print window', onSelect: printReport },
      ]}
      files={[
        { label: 'JSON', href: file('json') },
        { label: 'CSV (open issues)', href: file('csv') },
        { label: 'Markdown', href: file('markdown') },
      ]}
    />
  )
}
