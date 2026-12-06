// ClearFilters: the small red "Clear filters" text button at the end of a filter row (after the
// chip tabs on Issues, after the dropdowns on Scans, Alerts and Logs, after the search on an app's
// issue lists). Red text only (--critical-text), no fill; the page shows it only while filtered.
// Uses: lucide-react, lib/utils. Used by: IssuesPage, ScansPage, AlertsPage, LogsTab, IssueSearch.
import { X } from 'lucide-react'
import { cn } from '@/lib/utils'

export function ClearFilters({
  onClick,
  label = 'Clear filters',
  className,
}: {
  onClick: () => void
  label?: string
  className?: string
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        'inline-flex h-8 cursor-pointer items-center gap-1 rounded-md px-1.5 text-sm font-medium text-critical-text hover:underline hover:underline-offset-2',
        className,
      )}
    >
      <X className="size-3.5" aria-hidden />
      {label}
    </button>
  )
}
