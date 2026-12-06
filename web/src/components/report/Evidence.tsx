// The Evidence of an open finding, in ONE bordered container (EvidenceBox): its head row has the
// title and "Show raw"; under it the labelled facts as a two-column list (label, value; paths and
// URLs in mono), then a code finding's data flows (report/Flow), the places a leaked key was
// committed in (report/Places) and each long value (files, sample responses, JSON) as a wrapping,
// scrolling mono text with Copy. These are rows divided by hairlines, never boxes of their own.
// A leaked key whose service was asked gets one more fact, "Key" (report/KeyStatus).
// "Show raw" swaps in the evidence as the check stored it (minus fix_prompt), in the same container.
// Uses: lucide-react, src/lib/utils, report (Block, evidenceFormat, Flow, flowFormat, KeyStatus,
// Places).
// Used by: report/FindingBody, IssueSheet, pages/issues/IssuePage.
import { Braces, Copy, List } from 'lucide-react'
import { type ReactNode, useMemo, useState } from 'react'
import { cn } from '@/lib/utils'
import { copy } from './Block'
import { type EvidenceRow, formatEvidence, rawEvidence } from './evidenceFormat'
import { FlowBlock } from './Flow'
import { placeFlows } from './flowFormat'
import { KeyStatus, keyStatus } from './KeyStatus'
import { keyPlaces, PlacesBlock } from './Places'

export type { EvidenceRow }

/** The groups inside the container: full-width rows with a hairline between them. */
export const EVIDENCE_GROUPS =
  'grid grid-cols-[minmax(0,1fr)] leading-relaxed [&>*]:px-3.5 [&>*]:py-3 [&>*+*]:border-t [&>*+*]:border-line'

/** The label-and-value list: the label in muted text on the left, the value on the right. */
export const EVIDENCE_FACTS =
  'grid grid-cols-[11rem_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-[0.8125rem]'

const TEXT =
  'max-h-64 overflow-auto font-mono text-[0.7812rem] leading-relaxed whitespace-pre-wrap [overflow-wrap:anywhere]'

/** A path, a URL or a list of them: no spaces but the ones after commas, and a slash. */
const isPath = (v: string) => /[\\/]/.test(v) && !/\s/.test(v.replace(/, /g, ''))

/** The one container of a finding's evidence. In the panel (`flat`) it is a step off the panel's
 * body; in the printed report it is the card the other blocks are. */
export function EvidenceBox({
  flat,
  as: Heading = 'h4',
  aside,
  children,
}: {
  flat?: boolean
  /** The title's level: h4 beside a finding's other blocks, h2 on the Issue page. */
  as?: 'h2' | 'h4'
  /** The control in the container's top-right corner (Show raw). */
  aside?: ReactNode
  children: ReactNode
}) {
  const box = cn('overflow-hidden rounded-md border border-line', flat ? 'bg-well' : 'bg-card')
  return (
    // Printed, the section is the card itself, like the blocks beside it; in the panel the
    // section is one of the body's plain sections and the container sits inside it.
    <section
      className={cn('min-w-0 break-inside-avoid', !flat && box, !flat && 'xl:col-span-2')}
      data-evidence={!flat || undefined}
    >
      <div data-evidence={flat || undefined} className={flat ? box : undefined}>
        <div className="flex min-h-10 items-center gap-3 border-b border-line py-1.5 pr-2 pl-3.5">
          <Heading className="font-sans text-xs font-semibold tracking-[0.06em] text-muted uppercase">
            Evidence
          </Heading>
          {aside && (
            <div className="ml-auto flex items-center gap-1" data-no-print>
              {aside}
            </div>
          )}
        </div>
        {children}
      </div>
    </section>
  )
}

function MonoText({ label, text }: { label: string; text: string }) {
  return (
    <div className="min-w-0" data-evidence-block>
      <div className="mb-1 flex items-center justify-between text-xs text-muted">
        <span>{label}</span>
        <button
          type="button"
          data-no-print
          aria-label={`Copy ${label}`}
          className="inline-flex cursor-pointer items-center gap-1 rounded-sm px-1 text-muted hover:text-fg"
          onClick={() => void copy(text, `${label} copied`)}
        >
          <Copy className="size-3" aria-hidden /> Copy
        </button>
      </div>
      <pre tabIndex={0} className={TEXT}>
        {text}
      </pre>
    </div>
  )
}

export function EvidenceBlock({ row, flat }: { row: EvidenceRow; flat?: boolean }) {
  const [raw, setRaw] = useState(false)
  const { facts, blocks } = useMemo(() => formatEvidence(row), [row])
  const flows = useMemo(() => placeFlows(row.evidence), [row.evidence])
  const listed = useMemo(() => keyPlaces(row.evidence).places.length > 1, [row.evidence])
  const status = keyStatus(row.evidence)
  const empty =
    facts.length === 0 && blocks.length === 0 && flows.length === 0 && !listed && !status
  return (
    <EvidenceBox
      flat={flat}
      aside={
        <button
          type="button"
          aria-pressed={raw}
          onClick={() => setRaw(!raw)}
          className="inline-flex cursor-pointer items-center gap-1 rounded-sm px-1.5 py-0.5 text-xs text-muted hover:bg-hover hover:text-fg"
        >
          {raw ? (
            <List className="size-3" aria-hidden />
          ) : (
            <Braces className="size-3" aria-hidden />
          )}
          {raw ? 'Show readable' : 'Show raw'}
        </button>
      }
    >
      {raw ? (
        <div className={EVIDENCE_GROUPS}>
          <MonoText label="Raw evidence (JSON)" text={rawEvidence(row)} />
        </div>
      ) : (
        <div className={EVIDENCE_GROUPS}>
          {(facts.length > 0 || status) && (
            <dl className={EVIDENCE_FACTS} data-evidence-facts>
              {status && (
                <div className="contents">
                  <dt className="text-muted">Key</dt>
                  <dd className="min-w-0">
                    <KeyStatus status={status} />
                  </dd>
                </div>
              )}
              {facts.map((f) => (
                <div key={f.label} className="contents">
                  <dt className="text-muted [overflow-wrap:anywhere]">{f.label}</dt>
                  <dd
                    className={cn(
                      'min-w-0 [overflow-wrap:anywhere]',
                      isPath(f.value) && 'font-mono text-[0.7812rem]',
                    )}
                  >
                    {f.value}
                  </dd>
                </div>
              ))}
            </dl>
          )}
          <FlowBlock flows={flows} />
          <PlacesBlock evidence={row.evidence} />
          {blocks.map((b) => (
            <MonoText key={b.label} label={b.label} text={b.text} />
          ))}
          {empty && <p className="text-muted">{row.where || 'No details were stored.'}</p>}
        </div>
      )}
    </EvidenceBox>
  )
}
