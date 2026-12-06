// Confidence: how sure an issue is true. ConfidenceBars is the mark on a row: four small bars like
// signal strength (1 weak to 4 proven filled). Hover or keyboard focus names the level ("Strong
// confidence") and says to click; a click opens a small pop-up with the reason, what is missing
// for a higher level, and what the four levels mean. ConfidenceMark is the bars with the word,
// for a panel's header. ConfidenceNote is the same in words, for the issue panel, the Issue page
// and a report's finding. ConfidenceFilter is the row of level chips on Issues.
// Uses: ui/tooltip, ui/dialog, react-router, lib/confidence, lib/utils.
// Used by: IssueLine, IssueSheet, report/FindingBody, pages/issues (IssuesPage, IssuePage).
import { useState } from 'react'
import { Link } from 'react-router'
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog'
import { Tooltip } from '@/components/ui/tooltip'
import {
  CONFIDENCE_LEVELS,
  type ConfidenceLevel,
  confidenceBars,
  confidenceLabel,
  isConfidence,
} from '@/lib/confidence'
import { cn } from '@/lib/utils'

export interface ConfidenceInfo {
  confidence?: string | null
  confidence_reason?: string | null
  confidence_hint?: string | null
}

const HEIGHTS = ['h-[35%]', 'h-[55%]', 'h-[78%]', 'h-full']
const HEAD = 'mb-1 text-xs font-semibold tracking-[0.06em] text-muted uppercase'

const LEVEL_MEANS: Record<ConfidenceLevel, string> = {
  proven: 'Seen directly, or reproduced.',
  strong: 'A precise match with supporting evidence. Not reproduced.',
  plausible: 'A real match, but one link in the chain is assumed.',
  weak: 'A hint. Worth a look when you have time.',
}

export function ConfidenceBars({ of, className }: { of: ConfidenceInfo; className?: string }) {
  const [open, setOpen] = useState(false)
  if (!isConfidence(of.confidence)) return null
  const level = of.confidence
  const filled = confidenceBars(level)
  const word = confidenceLabel(level)
  return (
    <>
      <Tooltip
        side="left"
        content={
          <span data-confidence-tip className="block">
            <span className="block">
              <b className="font-semibold">{word}</b> confidence
            </span>
            <span className="block opacity-80">Click the icon to see more</span>
          </span>
        }
      >
        <button
          type="button"
          aria-label={`Confidence: ${word}`}
          aria-haspopup="dialog"
          data-confidence={level}
          onClick={(e) => {
            e.stopPropagation() // the row behind it opens the issue; this opens the explanation
            setOpen(true)
          }}
          className={cn(
            'inline-flex h-3.5 w-[18px] shrink-0 cursor-pointer items-end gap-0.5 rounded-sm',
            className,
          )}
        >
          <Bars filled={filled} />
        </button>
      </Tooltip>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent aria-describedby={undefined} className="max-w-md">
          <DialogTitle className="flex items-center gap-2.5">
            <span aria-hidden className="inline-flex h-4 w-5 shrink-0 items-end gap-0.5">
              <Bars filled={filled} />
            </span>
            {word} confidence
          </DialogTitle>
          <div className="mt-4 space-y-4 text-sm leading-relaxed">
            {of.confidence_reason && (
              <div>
                <h3 className={HEAD}>Why this level</h3>
                <p>{of.confidence_reason}</p>
              </div>
            )}
            {of.confidence_hint && (
              <div>
                <h3 className={HEAD}>What would raise it</h3>
                <p>{of.confidence_hint}</p>
              </div>
            )}
            <div className="border-t border-line pt-4">
              <h3 className={HEAD}>The four levels</h3>
              <ul className="space-y-1.5">
                {CONFIDENCE_LEVELS.map((l) => (
                  <li
                    key={l}
                    aria-current={l === level || undefined}
                    className={cn('flex gap-2.5', l !== level && 'text-muted')}
                  >
                    <span
                      aria-hidden
                      className="mt-1 inline-flex h-3.5 w-[18px] shrink-0 items-end gap-0.5"
                    >
                      <Bars filled={confidenceBars(l)} />
                    </span>
                    <span>
                      <b className="font-semibold">{confidenceLabel(l)}.</b> {LEVEL_MEANS[l]}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
            <p className="text-muted">
              Confidence says how sure the finding is true. It never changes how severe it is.{' '}
              <Link to="/docs/confidence" className="text-fg underline underline-offset-2">
                How confidence works
              </Link>
            </p>
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}

function Bars({ filled }: { filled: number }) {
  return HEIGHTS.map((h, i) => (
    <i
      key={h}
      aria-hidden
      data-filled={i < filled || undefined}
      className={cn(
        'w-[3px] rounded-[1px]',
        h,
        i >= filled ? 'bg-line' : filled > 2 ? 'bg-fg' : 'bg-muted',
      )}
    />
  ))
}

/** The bars and the word on one line, for a panel's header. Not focusable: the reason is in the
 * panel's body, and here on hover. */
export function ConfidenceMark({ of, className }: { of: ConfidenceInfo; className?: string }) {
  if (!isConfidence(of.confidence)) return null
  const why = [of.confidence_reason, of.confidence_hint].filter(Boolean).join(' ')
  return (
    <span
      data-confidence-mark={of.confidence}
      title={why || undefined}
      className={cn('inline-flex items-center gap-1.5 text-xs font-medium text-muted', className)}
    >
      <span aria-hidden className="inline-flex h-3.5 w-[18px] shrink-0 items-end gap-0.5">
        <Bars filled={confidenceBars(of.confidence)} />
      </span>
      <span>
        <span className="sr-only">Confidence: </span>
        {confidenceLabel(of.confidence)}
      </span>
    </span>
  )
}

/** The level as a word with its reason and what is missing for a higher level. */
export function ConfidenceNote({ of, className }: { of: ConfidenceInfo; className?: string }) {
  if (!isConfidence(of.confidence)) return null
  return (
    <p data-confidence-note className={cn('text-sm leading-relaxed', className)}>
      <span className="font-semibold">{confidenceLabel(of.confidence)}.</span>{' '}
      {of.confidence_reason}
      {of.confidence_hint && <span className="text-muted"> {of.confidence_hint}</span>}
    </p>
  )
}

export function ConfidenceFilter({
  value,
  onChange,
  className,
}: {
  value: readonly ConfidenceLevel[]
  onChange: (levels: ConfidenceLevel[]) => void
  className?: string
}) {
  const toggle = (level: ConfidenceLevel) =>
    onChange(
      value.includes(level)
        ? value.filter((l) => l !== level)
        : CONFIDENCE_LEVELS.filter((l) => l === level || value.includes(l)),
    )
  const chip = (on: boolean) =>
    cn(
      'inline-flex h-8 cursor-pointer items-center rounded-full px-3.5 text-sm font-medium transition-colors',
      on
        ? 'state-on'
        : 'bg-chip text-muted hover:bg-chip-hover hover:text-fg active:bg-active-press',
    )
  return (
    <div
      role="group"
      aria-label="Confidence"
      className={cn('flex flex-wrap items-center gap-1.5', className)}
    >
      <span aria-hidden className="mr-1 text-sm text-muted">
        Confidence
      </span>
      <button
        type="button"
        aria-pressed={value.length === 0}
        onClick={() => onChange([])}
        className={chip(value.length === 0)}
      >
        All
      </button>
      {CONFIDENCE_LEVELS.map((level) => (
        <button
          key={level}
          type="button"
          aria-pressed={value.includes(level)}
          onClick={() => toggle(level)}
          className={chip(value.includes(level))}
        >
          {confidenceLabel(level)}
        </button>
      ))}
    </div>
  )
}
