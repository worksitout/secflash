// ScoreBasis: what a score rests on, next to the score: "Based on 6 of 9 checks", or why there is
// no score when the checks that carry the group couldn't run. Nothing for a report from before
// these figures were kept.
// Uses: lib/utils. Used by: report (GroupTabs, GroupPanel), pages/app/OverviewPage,
// AppPanel.
import { cn } from '@/lib/utils'

export interface Basis {
  ran: number
  of: number
}

/** "6 of 9 checks": how many of the group's checks looked, out of those in the report. */
export const basisCount = (b: Basis) => `${b.ran} of ${b.of} check${b.of === 1 ? '' : 's'}`

export function basisText(b: Basis | null | undefined): string | null {
  return b && b.of > 0 ? `Based on ${basisCount(b)}` : null
}

export function ScoreBasis({
  basis,
  noScore,
  className,
}: {
  basis: Basis | null | undefined
  /** Why the group has no score; shown in place of the count. */
  noScore?: string | null
  className?: string
}) {
  const text = noScore || basisText(basis)
  if (!text) return null
  return <span className={cn('text-xs text-muted', className)}>{text}</span>
}
