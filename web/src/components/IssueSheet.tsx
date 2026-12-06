// IssueSheet: the one panel behind every issue row, a sheet on the right so the list stays in view.
// Top to bottom: a head band (ID, severity, status, confidence, marks, the X; the title; the
// location), a small strip of facts (MetaStrip: the app, first seen, last checked), the body, which
// scrolls, and a foot band with the actions. Modal: Esc, the X or the backdrop closes it and focus
// goes back to the row. IssueDetails is the body for issues that aren't report rows, as sections
// with a hairline between them: what it means, confidence, then the code's guide around the
// evidence. StatusPill is an issue's status.
// Uses: radix-ui, react-router, ui/dialog, IssueLine (SeverityWord), report/Codes (chips),
// report/Evidence, codes/CodeGuide, Confidence, SolidLabel, lib/issueCodes, lib/utils.
// Used by: report/ReportSheet, IssueRow, ResultRow, pages/monitoring/MonitorRows,
// pages/app/MapIssueSheet, pages/issues/IssuePage.
import { Dialog as DialogPrimitive } from 'radix-ui'
import { Children, Fragment, isValidElement, type ReactNode, type SyntheticEvent } from 'react'
import { Link } from 'react-router'
import { CodeGuide, Part, SECTIONS } from '@/components/codes/CodeGuide'
import { type ConfidenceInfo, ConfidenceMark, ConfidenceNote } from '@/components/Confidence'
import { SeverityWord } from '@/components/IssueLine'
import { AttackChip, CodeTip, OwaspChip } from '@/components/report/Codes'
import { type EvidenceRow, EvidenceBlock } from '@/components/report/Evidence'
import { formatEvidence } from '@/components/report/evidenceFormat'
import { SolidLabel } from '@/components/SolidLabel'
import { DialogCloseButton } from '@/components/ui/dialog'
import { codeInfo } from '@/lib/issueCodes'
import { cn } from '@/lib/utils'

// The sheet is portalled, but React events still bubble to the row that holds it: stop them here.
const stop = (e: SyntheticEvent) => e.stopPropagation()

export function StatusPill({ status }: { status: string }) {
  const tone =
    status === 'fixed'
      ? 'ok'
      : status === 'ignored' || status === 'expected' || status === 'snoozed'
        ? 'neutral'
        : 'info'
  return (
    <SolidLabel tone={tone} className="capitalize">
      {status}
    </SolidLabel>
  )
}

/** A fragment's children count as items of their own. */
function items(node: ReactNode): ReactNode[] {
  return Children.toArray(node).flatMap((c) =>
    isValidElement<{ children?: ReactNode }>(c) && c.type === Fragment
      ? items(c.props.children)
      : [c],
  )
}

/** One small quiet line of facts with middots between them and a hairline under it. Nothing when
 * there are no facts. */
export function MetaStrip({ children, className }: { children: ReactNode; className?: string }) {
  const list = items(children)
  if (list.length === 0) return null
  return (
    <div
      data-issue-meta
      className={cn(
        'flex flex-wrap items-center gap-x-2 border-b border-line py-1.5 text-[0.7188rem] leading-5 text-muted',
        className,
      )}
    >
      {list.map((item, i) => (
        <Fragment key={i}>
          {i > 0 && <span aria-hidden>·</span>}
          {item}
        </Fragment>
      ))}
    </div>
  )
}

/** The app's name in a meta strip, linking to the app. */
export function MetaAppLink({ appId, name }: { appId: number; name: string }) {
  return (
    <Link
      to={`/apps/${appId}/overview`}
      className="text-muted underline-offset-2 hover:text-fg hover:underline"
    >
      {name}
    </Link>
  )
}

export function IssueSheet({
  open,
  onOpenChange,
  returnFocus,
  code,
  severity,
  label,
  title,
  where,
  status,
  tags,
  confidence,
  meta,
  footer,
  children,
}: {
  /** How sure the issue is true: the bars and the word in the head. */
  confidence?: ConfidenceInfo
  /** The strip under the head: the app, first seen, last checked. Its items get middots. */
  meta?: ReactNode
  open: boolean
  onOpenChange: (open: boolean) => void
  /** The row's button: focus goes back there on close (there is no Radix Trigger). */
  returnFocus?: () => HTMLElement | null | undefined
  code?: string | null
  severity: string
  /** The severity's word, when it isn't the usual one. */
  label?: string
  title: string
  where?: ReactNode
  status?: string
  /** Small marks beside the status (New, Possible). */
  tags?: ReactNode
  footer?: ReactNode
  children: ReactNode
}) {
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay
          data-no-print
          className="sf-dialog-overlay fixed inset-0 z-50 bg-overlay/50"
          onClick={stop}
        />
        <DialogPrimitive.Content
          data-no-print
          data-issue-sheet={code ?? ''}
          aria-describedby={undefined}
          className="sf-dialog-overlay fixed inset-y-0 right-0 z-50 flex w-full max-w-[44rem] flex-col border-l border-line bg-card shadow-xl"
          onClick={stop}
          onKeyDown={stop}
          onCloseAutoFocus={(e) => {
            const el = returnFocus?.()
            if (!el?.isConnected) return
            e.preventDefault()
            el.focus()
          }}
        >
          <header data-issue-head className="shrink-0 border-b border-line bg-subhead px-6 py-4">
            <div className="flex items-start gap-3">
              <div className="flex min-h-7 min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1.5">
                {code && (
                  <CodeTip
                    code={code}
                    className="inline-flex h-5 items-center rounded-sm border border-line bg-raised px-1.5 font-mono text-[0.7188rem] font-medium text-muted"
                  />
                )}
                <SeverityWord severity={severity} label={label} />
                {status && <StatusPill status={status} />}
                {confidence && <ConfidenceMark of={confidence} />}
                {tags}
              </div>
              <DialogCloseButton />
            </div>
            <DialogPrimitive.Title className="mt-2.5 font-heading text-lg leading-snug font-extrabold [overflow-wrap:anywhere]">
              {title}
            </DialogPrimitive.Title>
            {where && (
              <p className="mt-1.5 font-mono text-xs text-muted [overflow-wrap:anywhere]">
                {where}
              </p>
            )}
          </header>
          <MetaStrip className="shrink-0 px-6">{meta}</MetaStrip>
          <div data-issue-body className="min-h-0 flex-1 overflow-y-auto px-6 py-5">
            {children}
          </div>
          {footer && (
            // `empty:hidden`: actions that all render nothing leave no band behind.
            <footer
              data-issue-foot
              className="flex shrink-0 flex-wrap items-center gap-2 border-t border-line bg-subhead px-6 py-3 empty:hidden"
            >
              {footer}
            </footer>
          )}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}

/** The panel's body for a server, Cloud, Issues or Monitoring row: the row's own words first, then
 * the code's guide around the evidence. */
export function IssueDetails({
  code,
  summary,
  fix,
  confidence,
  evidence,
}: {
  code?: string | null
  summary?: string
  fix?: string
  /** How sure the issue is true, with the reason; left out for rows that have none. */
  confidence?: ConfidenceInfo
  /** The issue's stored evidence, when there is any. */
  evidence?: EvidenceRow
}) {
  const c = code ? codeInfo(code) : undefined
  const meaning = c && !c.why.startsWith(c.meaning) ? c.meaning : ''
  const about = summary || meaning
  const shown = evidence && hasEvidence(evidence)
  return (
    // One column that can't grow past the panel: a long code line or a row of tabs scrolls inside
    // its own block instead of pushing the text out of view. Each part is a section, with a
    // hairline between them.
    <div className={SECTIONS} data-issue-details>
      {c && c.owasp.length + c.attack.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5" data-labels>
          {c.owasp.map((id) => (
            <OwaspChip key={id} id={id} cwe={c.cwe} />
          ))}
          {c.attack.map((id) => (
            <AttackChip key={id} id={id} />
          ))}
        </div>
      )}
      {about && (
        <Part title="What it means">
          <p className="text-sm leading-relaxed">{about}</p>
          {summary && meaning && <p className="text-sm leading-relaxed text-muted">{meaning}</p>}
        </Part>
      )}
      {confidence?.confidence && (
        <Part title="Confidence">
          <ConfidenceNote of={confidence} />
        </Part>
      )}
      <CodeGuide
        divided
        c={c}
        fix={fix}
        evidence={shown ? <EvidenceBlock row={evidence} flat /> : undefined}
      />
    </div>
  )
}

function hasEvidence(row: EvidenceRow): boolean {
  const { facts, blocks } = formatEvidence(row)
  return facts.length > 0 || blocks.length > 0
}
