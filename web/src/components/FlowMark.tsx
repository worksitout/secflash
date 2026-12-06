// FlowMark: a small quiet icon on an issue row whose evidence holds a data path (a code finding
// traced from where request data comes in to where it ends up), so such issues can be spotted in
// a list. The path itself shows in the open panel (report/Flow). No words on the row: the name is
// the icon's accessible label and its hover text.
// Uses: lucide-react, report/flowFormat, lib/utils. Used by: IssueRow.
import { Route } from 'lucide-react'
import { placeFlows } from '@/components/report/flowFormat'
import { cn } from '@/lib/utils'

export const FLOW_MARK = 'Path traced from input'

export function FlowMark({ evidence, className }: { evidence: unknown; className?: string }) {
  if (placeFlows(evidence).length === 0) return null
  return (
    <span
      role="img"
      aria-label={FLOW_MARK}
      title={FLOW_MARK}
      className={cn('inline-flex shrink-0 text-muted', className)}
    >
      <Route aria-hidden className="size-4" />
    </span>
  )
}
