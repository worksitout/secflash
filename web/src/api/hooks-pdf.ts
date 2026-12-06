// React Query hooks for a report's PDF files (the Export menu: ask for one, watch it being made,
// cancel it) and for the PDF branding in Settings → Advanced (name, logo, paper size; admins only).
// The list polls every 2 s only while a PDF is waiting or being made.
// Uses: @tanstack/react-query, src/api/client. Used by: components/report/PdfExport,
// pages/settings/PdfBrandingCard.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type ReportPdf = components['schemas']['PdfOut']
export type PdfVariant = ReportPdf['variant']
export type PdfBranding = components['schemas']['BrandingOut']

const OPEN = ['queued', 'running', 'cancelling']
/** Waiting or being made. */
export const pdfIsOpen = (pdf: ReportPdf | undefined) => !!pdf && OPEN.includes(pdf.status)

const pdfKey = (scanId: number) => ['report-pdfs', scanId]

export const useReportPdfs = (scanId: number) =>
  useQuery({
    queryKey: pdfKey(scanId),
    queryFn: () =>
      call(api.GET('/api/reports/{scan_id}/pdf', { params: { path: { scan_id: scanId } } })),
    refetchInterval: (q) =>
      q.state.status !== 'error' && q.state.data?.some(pdfIsOpen) ? 2000 : false,
  })

/** Put the answer in the list at once, so the menu shows the new state without waiting a poll. */
function useKeep(scanId: number) {
  const qc = useQueryClient()
  return (pdf: ReportPdf) =>
    qc.setQueryData<ReportPdf[]>(pdfKey(scanId), (old = []) => [
      ...old.filter((p) => p.variant !== pdf.variant),
      pdf,
    ])
}

export function useMakePdf(scanId: number) {
  const keep = useKeep(scanId)
  return useMutation({
    mutationFn: (variant: PdfVariant) =>
      call(
        api.POST('/api/reports/{scan_id}/pdf', {
          params: { path: { scan_id: scanId } },
          body: { variant },
        }),
      ),
    onSuccess: keep,
  })
}

export function useCancelPdf(scanId: number) {
  const keep = useKeep(scanId)
  return useMutation({
    mutationFn: (pdfId: number) =>
      call(
        api.DELETE('/api/reports/{scan_id}/pdf/{pdf_id}', {
          params: { path: { scan_id: scanId, pdf_id: pdfId } },
        }),
      ),
    onSuccess: keep,
  })
}

const BRANDING = ['pdf-branding']

export const usePdfBranding = () =>
  useQuery({
    queryKey: BRANDING,
    queryFn: () => call(api.GET('/api/settings/pdf-branding')),
  })

export function useSavePdfBranding() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: { name: string; paper: PdfBranding['paper'] }) =>
      call(api.PUT('/api/settings/pdf-branding', { body })),
    onSuccess: (data) => qc.setQueryData(BRANDING, data),
  })
}

/** Save a logo (a PNG file as base64), or remove it with null. */
export function useSavePdfLogo() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (png_base64: string | null) =>
      png_base64 === null
        ? call(api.DELETE('/api/settings/pdf-branding/logo'))
        : call(api.PUT('/api/settings/pdf-branding/logo', { body: { png_base64 } })),
    onSuccess: (data) => qc.setQueryData(BRANDING, data),
  })
}
