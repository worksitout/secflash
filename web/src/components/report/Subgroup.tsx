// One subgroup of a report group (e.g. Security headers, SF-SEC-100–199) as one card: a head band in
// its own tone (--subhead) with the name, the Lighthouse score where there is one, the code range
// and the counts; under it how its check ended when that wasn't clean, the finding rows, an empty
// state, what Code's scan could not read (ScanNotes), the facts seen about the host (Nuclei
// "detect" results: not issues, not scored) as one quiet row, Code's SBOM (counts and Download
// SBOM) as another, and the passed checks as an accordion (open when there is nothing else).
// Uses: report (Codes, FindingRow, Outcome, util), ScanNotes, src/api/report, lib/sbomText.
// Used by: report/GroupPanel.
import {
  Check,
  ChevronDown,
  CircleCheck,
  CircleDashed,
  Download,
  Info,
  Package,
} from 'lucide-react'
import { memo, useState } from 'react'
import type { HostFact, SbomInfo, Sub } from '@/api/report'
import { ScanNotes } from '@/components/ScanNotes'
import { sbomText } from '@/lib/sbomText'
import { cn } from '@/lib/utils'
import { RangeChip } from './Codes'
import { FindingRow } from './FindingRow'
import { OutcomeNotice } from './Outcome'
import { DOT, SEV, SEVS, rowDomId, scoreText } from './util'

export function Passed({ items, defaultOpen }: { items: string[]; defaultOpen: boolean }) {
  const [open, setOpen] = useState(defaultOpen)
  return (
    <div data-open={open}>
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="flex w-full cursor-pointer items-center gap-2.5 px-4 py-[11px] text-[0.8125rem] text-muted hover:bg-hover hover:text-fg"
      >
        <CircleCheck className="size-4 text-ok" aria-hidden />
        {items.length} check{items.length > 1 ? 's' : ''} passed
        <ChevronDown
          data-no-print
          className={cn('ml-auto size-4 transition-transform', open && 'rotate-180')}
          aria-hidden
        />
      </button>
      <ul
        data-print-show
        className={cn('columns-2 gap-x-7 px-4 pb-3 pl-11 text-[0.8125rem]', !open && 'hidden')}
      >
        {items.map((p) => (
          <li key={p} className="flex break-inside-avoid items-center gap-2 py-[3px]">
            <Check className="size-3.5 shrink-0 text-ok" aria-hidden />
            {p}
          </li>
        ))}
      </ul>
    </div>
  )
}

/** The Code subgroup's SBOM: one quiet row with its counts and the download link. */
export function SbomRow({ sbom }: { sbom: SbomInfo }) {
  return (
    <div data-sbom className="flex items-center gap-2.5 px-4 py-[11px] text-[0.8125rem] text-muted">
      <Package className="size-4 text-info" aria-hidden />
      Software bill of materials (SBOM)
      <span className="text-xs">· {sbomText(sbom)}</span>
      <a
        href={sbom.href}
        download
        data-no-print
        className="ml-auto inline-flex items-center gap-1.5 text-fg underline underline-offset-2"
      >
        <Download className="size-3.5" aria-hidden />
        Download SBOM
      </a>
    </div>
  )
}

/** Facts about the host: one quiet row that opens to a table of what was seen. */
export function HostFacts({ facts }: { facts: HostFact[] }) {
  const [open, setOpen] = useState(false)
  return (
    <div data-open={open} data-host-facts>
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="flex w-full cursor-pointer items-center gap-2.5 px-4 py-[11px] text-[0.8125rem] text-muted hover:bg-hover hover:text-fg"
      >
        <Info className="size-4 text-info" aria-hidden />
        What we saw about the host
        <span className="font-mono text-xs">{facts.length}</span>
        <span className="text-xs">· facts, not issues; not part of the score</span>
        <ChevronDown
          data-no-print
          className={cn('ml-auto size-4 transition-transform', open && 'rotate-180')}
          aria-hidden
        />
      </button>
      <div data-print-show className={cn('px-4 pb-3 pl-11', !open && 'hidden')}>
        <table className="w-full border-collapse text-[0.8125rem]">
          <tbody>
            {facts.map((f) => (
              <tr key={f.finding_id} className="[&>td]:border-t [&>td]:border-line">
                <td className="py-1.5 pr-4 align-top">{f.title}</td>
                <td className="py-1.5 pr-4 align-top font-mono text-xs text-muted [overflow-wrap:anywhere]">
                  {f.values.join(' · ') || '–'}
                </td>
                <td className="w-0 py-1.5 align-top font-mono text-xs whitespace-nowrap text-muted">
                  {f.template}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

export const Subgroup = memo(function Subgroup({
  sub,
  appId,
  anchors,
  clean,
}: {
  sub: Sub
  appId: number
  /** Give rows their jump-to ids (false for the copy printed for the other device). */
  anchors: boolean
  clean: boolean
}) {
  const counts = { critical: 0, medium: 0, info: 0 }
  for (const r of sub.rows) counts[r.severity as keyof typeof counts]++
  const failedOnly = !sub.ran
  const facts = sub.facts ?? []
  return (
    <div className="surface mt-[22px] overflow-hidden rounded-lg border border-line">
      <div className="flex min-h-11 items-center gap-2.5 border-b border-line bg-subhead px-4 py-2">
        <h3 className="text-[0.9375rem]">{sub.name}</h3>
        {sub.lighthouse != null && (
          <span className="inline-flex items-center gap-1.5 text-[0.7812rem] text-muted">
            Lighthouse{' '}
            <b className={cn('font-heading text-sm', scoreText(sub.lighthouse))}>
              {sub.lighthouse}
            </b>
          </span>
        )}
        {sub.note && <span className="text-[0.7812rem] text-muted">{sub.note}</span>}
        <RangeChip range={sub.range} name={sub.name} />
        <div className="ml-auto flex gap-3 text-[0.7812rem] text-muted">
          {SEVS.filter((k) => counts[k]).map((k) => (
            <span key={k} className="inline-flex items-center gap-1.5">
              <span className={cn('size-2 rounded-full', DOT[k])} />
              {counts[k]} {SEV[k].toLowerCase()}
            </span>
          ))}
          {sub.passed.length > 0 && (
            <span className="inline-flex items-center gap-1.5">
              <span className={cn('size-2 rounded-full', DOT.ok)} />
              {sub.passed.length} passed
            </span>
          )}
          {facts.length > 0 && (
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full border border-muted" />
              {facts.length} fact{facts.length > 1 ? 's' : ''}
            </span>
          )}
        </div>
      </div>
      <div className="divide-y divide-line">
        {sub.outcome && <OutcomeNotice outcome={sub.outcome} appId={appId} />}
        {sub.rows.map((r) => (
          <FindingRow key={r.key} row={r} domId={anchors ? rowDomId(r.key) : undefined} />
        ))}
        {sub.empty && (
          <div className="flex items-center gap-2 px-4 py-3.5 text-[0.8125rem] text-muted">
            <CircleDashed className="size-4" aria-hidden />
            {sub.empty}
          </div>
        )}
        <ScanNotes notes={sub.notes} className="px-4 py-3" />
        {facts.length > 0 && <HostFacts facts={facts} />}
        {sub.sbom && <SbomRow sbom={sub.sbom} />}
        {sub.passed.length > 0 && !failedOnly && (
          <Passed
            items={sub.passed}
            defaultOpen={clean || (sub.rows.length === 0 && sub.passed.length <= 4)}
          />
        )}
      </div>
    </div>
  )
})
