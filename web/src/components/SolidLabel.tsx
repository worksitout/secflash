// SolidLabel: a status as a small square label, filled in its colour (ok, medium, critical, info)
// with white or near-black words, or the quiet neutral one (raised fill, hairline) for states like
// Paused or Ignored. No dot, no round corners. The one look of every status and state label.
// Uses: tokens (--*-fill, --on-fill, --radius-label), src/lib/utils. Used by: StatusBadge,
// IssueSheet (StatusPill), report/Outcome (OutcomePill), servers/ProtectionCards, cloud/CloudGroup.
import type { ComponentProps } from 'react'
import { cn } from '@/lib/utils'

export type LabelTone = 'ok' | 'medium' | 'critical' | 'info' | 'neutral'

const TONE: Record<LabelTone, string> = {
  ok: 'bg-ok-fill text-on-fill',
  medium: 'bg-medium-fill text-on-medium-fill',
  critical: 'bg-critical-fill text-on-fill',
  info: 'bg-info-fill text-on-fill',
  neutral: 'border border-line bg-raised text-fg',
}

export function SolidLabel({
  tone,
  className,
  ...rest
}: { tone: LabelTone } & ComponentProps<'span'>) {
  return (
    <span
      data-tone={tone}
      className={cn(
        'inline-flex h-5.5 shrink-0 items-center rounded-label px-1.75 text-xs leading-none font-semibold whitespace-nowrap',
        TONE[tone],
        className,
      )}
      {...rest}
    />
  )
}
