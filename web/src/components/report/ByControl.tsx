// The report's "By control" section, under What ran: one line per NIST SP 800-53 control a check
// in this report looks at, with the checks that ran, the open findings, those fixed in the 30 days
// before the report and the CWE classes the checks look for. "Evidence pack, PDF" asks the server
// for the PDF (a job in the worker, like the report's other PDFs; the Export menu announces when it
// is ready) and turns into its download link; "CSV" downloads the table. Only on the report page of
// a finished full report: the PDF's print page has no login to fetch it with.
// Uses: lucide-react, src/api (controls, hooks-pdf), ui/button, lib/reportActions, lib/utils.
// Used by: report/ReportBottom.
import { Download, FileDown, Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import type { ReportData } from '@/api/report'
import { type ControlRow, controlsCsvHref, useReportControls } from '@/api/controls'
import { pdfIsOpen, useMakePdf, useReportPdfs } from '@/api/hooks-pdf'
import { Button } from '@/components/ui/button'
import { useReportActions } from '@/lib/reportActions'
import { errorText } from '@/lib/utils'

const HEAD =
  'border-b border-line px-4 py-2.5 text-left text-xs font-semibold tracking-[0.05em] text-muted uppercase'
const CELL = 'px-4 py-2.5 align-top'
/** The CWE classes shown in a line; the rest are "+3 more" (the CSV and PDF list them all). */
const SHOWN_CWE = 3

function PackButton({ scanId }: { scanId: number }) {
  const pdf = (useReportPdfs(scanId).data ?? []).find((p) => p.variant === 'controls')
  const make = useMakePdf(scanId)
  const label = 'Evidence pack, PDF'
  if (pdf?.file && !pdfIsOpen(pdf))
    return (
      <Button asChild variant="secondary" size="sm">
        <a href={pdf.file}>
          <FileDown /> {label}
        </a>
      </Button>
    )
  const busy = pdfIsOpen(pdf) || make.isPending
  return (
    <Button
      variant="secondary"
      size="sm"
      disabled={busy}
      onClick={() => make.mutate('controls', { onError: (e) => toast.error(errorText(e)) })}
    >
      {busy ? <Loader2 className="animate-spin" /> : <FileDown />}
      {busy ? 'Making the evidence pack' : label}
    </Button>
  )
}

function Count({ n, word }: { n: number; word: 'open' | 'fixed' }) {
  if (n === 0) return <span className="text-muted">{word === 'open' ? 'None open' : 'None'}</span>
  return <span className={word === 'open' ? 'text-medium-text' : ''}>{`${n} ${word}`}</span>
}

function Line({ row }: { row: ControlRow }) {
  const more = row.cwe.length - SHOWN_CWE
  return (
    <tr className="[&:not(:first-child)>td]:border-t [&>td]:border-line">
      <td className={`${CELL} font-mono text-xs font-medium whitespace-nowrap`}>{row.id}</td>
      <td className={`${CELL} font-medium`}>{row.name}</td>
      <td className={`${CELL} text-muted`}>{row.checks.map((c) => c.label).join(', ')}</td>
      <td className={`${CELL} whitespace-nowrap`}>
        <Count n={row.open} word="open" />
      </td>
      <td className={`${CELL} whitespace-nowrap`}>
        <Count n={row.fixed} word="fixed" />
      </td>
      <td className={`${CELL} font-mono text-xs text-muted`}>
        {row.cwe
          .slice(0, SHOWN_CWE)
          .map((w) => `CWE-${w.id}`)
          .join(', ') || 'None'}
        {more > 0 && <span className="font-sans"> +{more} more</span>}
      </td>
    </tr>
  )
}

export function ByControl({ r }: { r: ReportData }) {
  const onPage = useReportActions() !== null
  const finished = r.scan.status === 'done' || r.scan.status === 'failed'
  // Nothing is asked for elsewhere: the print page and the report tests have no query client.
  return onPage && finished ? <Section scanId={r.scan.id} /> : null
}

function Section({ scanId }: { scanId: number }) {
  const v = useReportControls(scanId).data
  if (!v || v.controls.length === 0) return null
  const n = v.controls.length
  return (
    <section aria-labelledby="by-control">
      <div className="mb-2.5 flex items-center gap-2.5">
        <h2 id="by-control" className="text-base">
          By control
        </h2>
        <span className="text-[0.8125rem] text-muted">
          {v.title} · CWE {v.cwe_version} · {n} {n === 1 ? 'control' : 'controls'} touched by this
          report
        </span>
        <span className="ml-auto flex gap-2" data-no-print>
          <PackButton scanId={scanId} />
          <Button asChild variant="secondary" size="sm">
            <a href={controlsCsvHref(scanId)}>
              <Download /> CSV
            </a>
          </Button>
        </span>
      </div>
      <div className="surface overflow-hidden rounded-lg border border-line">
        <table aria-label="By control" className="w-full border-collapse text-[0.8125rem]">
          <thead>
            <tr>
              {[
                'Control',
                'Name',
                'Checks that ran',
                'Findings',
                `Fixed in ${v.window_days} days`,
                'Weakness classes',
              ].map((h) => (
                <th key={h} scope="col" className={HEAD}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {v.controls.map((row) => (
              <Line key={row.id} row={row} />
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-2 text-[0.8125rem] text-muted">
        The PDF lists, per control, each check with its time and what it saw, and each finding with
        its code, status and dates.
      </p>
    </section>
  )
}
