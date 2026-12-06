// Score change since the previous scan: "+6 since 9 Oct" in green, "-3" in red, "no change".
// Nothing at all when there is no previous score to compare with.
// Uses: lucide-react. Used by: report/Overview, report/GroupPanel.
import { ArrowDown, ArrowUp, Minus } from 'lucide-react'
import { cn } from '@/lib/utils'

export function Delta({ value, since }: { value: number | null; since: string }) {
  if (value == null) return null
  const Icon = value > 0 ? ArrowUp : value < 0 ? ArrowDown : Minus
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 text-[0.7812rem]',
        value > 0 ? 'text-ok' : value < 0 ? 'text-critical' : 'text-muted',
      )}
    >
      <Icon className="size-[13px]" aria-hidden />
      {value === 0 ? 'no change' : `${value > 0 ? '+' : ''}${value}`} since {since}
    </span>
  )
}
