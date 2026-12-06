// IssueLine: the one row of an issue, everywhere an issue is listed: ID on the left, then the title,
// the location, and the confidence bars and the severity on the right, on a single line. The bars
// and the severity sit beside the row's button, not in it, so the bars can take keyboard focus for
// their tooltip; their slot is kept on rows without a confidence. Everything else lives in the panel
// (IssueSheet) that a click or Enter opens. The ID chip keeps its tooltip and opens the same panel.
// The last column is reserved, so the Mark as expected button appearing on hover moves nothing.
// SeverityWord is the dot and word of the right-hand column.
// Uses: report/Codes (CodeChip), SeverityBadge (SeverityDot, severity words), Confidence
// (ConfidenceBars), lib/utils.
// Used by: IssueRow, ResultRow, report/FindingRow, pages/monitoring/MonitorRows.
import type { ReactNode, Ref } from 'react'
import { type ConfidenceInfo, ConfidenceBars } from '@/components/Confidence'
import { CodeChip } from '@/components/report/Codes'
import { severityLabel, SeverityDot } from '@/components/SeverityBadge'
import { cn } from '@/lib/utils'

export function SeverityWord({
  severity,
  label,
  className,
}: {
  severity: string
  /** The word when it isn't the usual one (the report says Fix now, Fix soon, Good to know). */
  label?: string
  className?: string
}) {
  return (
    <span className={cn('inline-flex items-center gap-1.5 text-xs font-medium', className)}>
      <SeverityDot severity={severity} />
      <span className="whitespace-nowrap">{label ?? severityLabel(severity)}</span>
    </span>
  )
}

export function IssueLine({
  code,
  title,
  where,
  whereTitle,
  hover,
  severity,
  label,
  confidence,
  tags,
  lead,
  action,
  open,
  onOpen,
  buttonRef,
  className,
}: {
  code?: string | null
  title: string
  where: ReactNode
  /** The full location on hover; defaults to `where` when that is plain text. */
  whereTitle?: string
  /** A second line in the title's hover text (when it was last checked). */
  hover?: string
  severity: string
  /** The severity's word, when it isn't the usual one. */
  label?: string
  /** The issue's confidence: four bars before the severity. */
  confidence?: ConfidenceInfo
  /** Small marks after the title (New, Possible, Fixed). */
  tags?: ReactNode
  /** Before the ID: the bulk-select tick. */
  lead?: ReactNode
  /** The reserved last column: Mark as expected or Bring back. */
  action?: ReactNode
  open: boolean
  onOpen: () => void
  buttonRef?: Ref<HTMLButtonElement>
  className?: string
}) {
  return (
    <div
      data-issue-line
      // The line opens on a click anywhere; the chip, the tick and the action handle their own.
      onClick={(e) => {
        if (!(e.target as HTMLElement).closest('a, button, input, label')) onOpen()
      }}
      className={cn(
        'group/row flex cursor-pointer items-center hover:bg-hover',
        open && 'bg-raised',
        className,
      )}
    >
      {lead}
      <span className="w-[5.75rem] shrink-0">
        {code && <CodeChip code={code} onOpen={onOpen} />}
      </span>
      <button
        ref={buttonRef}
        type="button"
        aria-haspopup="dialog"
        aria-expanded={open}
        onClick={onOpen}
        className="grid min-w-0 flex-1 cursor-pointer grid-cols-[minmax(0,1fr)_minmax(0,38%)] items-center gap-4 py-2.5 text-left"
      >
        <span className="flex min-w-0 items-center gap-2">
          <span
            title={
              hover
                ? `${title}
${hover}`
                : title
            }
            className="min-w-0 truncate text-sm font-medium text-fg"
          >
            {title}
          </span>
          {tags}
        </span>
        <span
          title={whereTitle ?? (typeof where === 'string' ? where : undefined)}
          className="min-w-0 truncate font-mono text-xs text-muted"
        >
          {where}
        </span>
      </button>
      <span className="ml-4 flex w-[7.875rem] shrink-0 items-center gap-2">
        <span className="flex w-[18px] shrink-0">
          {confidence && <ConfidenceBars of={confidence} />}
        </span>
        <SeverityWord severity={severity} label={label} />
      </span>
      <span className="flex w-11 shrink-0 items-center justify-center">{action}</span>
    </div>
  )
}

/** A small mark after a row's title (New, Possible, Fixed). */
export function RowTag({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span
      title={title}
      className="inline-flex h-5 shrink-0 items-center rounded-sm border border-tag-line px-1.5 text-[0.7188rem] whitespace-nowrap text-tag-text"
    >
      {children}
    </span>
  )
}
