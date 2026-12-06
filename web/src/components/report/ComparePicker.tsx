// The report head's Compare button: a menu of the app's other finished reports (re-checks left
// out), the previous one first and marked, the rest newest first. Picking one opens the compare
// page /reports/:id/compare/:otherId. The list loads when the menu opens.
// Uses: lucide-react, react-router, ui/button, ui/dropdown-menu, src/api/hooks-compare,
// lib/scanFilters, report/util. Used by: report/ReportHead.
import { GitCompare } from 'lucide-react'
import { useState } from 'react'
import { useNavigate } from 'react-router'
import { useOtherReports } from '@/api/hooks-compare'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
} from '@/components/ui/dropdown-menu'
import { DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { reportKindLabel } from '@/lib/scanFilters'
import { shortDate } from './util'

export function ComparePicker({
  appId,
  scanId,
  previousId,
}: {
  appId: number
  scanId: number
  previousId: number | null
}) {
  const [open, setOpen] = useState(false)
  const navigate = useNavigate()
  const others = useOtherReports(appId, scanId, open)
  const rows = others.data ?? []
  // The previous report first: the comparison most people want.
  const sorted = [
    ...rows.filter((s) => s.id === previousId),
    ...rows.filter((s) => s.id !== previousId),
  ]
  return (
    <DropdownMenu open={open} onOpenChange={setOpen}>
      <DropdownMenuTrigger asChild>
        <Button variant="secondary">
          <GitCompare /> Compare
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="max-h-80 min-w-64 overflow-y-auto">
        <DropdownMenuLabel>Compare this report with</DropdownMenuLabel>
        {others.isLoading && <p className="px-2 py-1.5 text-[0.8125rem] text-muted">Loading…</p>}
        {others.isError && (
          <p className="px-2 py-1.5 text-[0.8125rem] text-muted">Couldn’t load the reports.</p>
        )}
        {others.isSuccess && sorted.length === 0 && (
          <p className="px-2 py-1.5 text-[0.8125rem] text-muted">
            No other finished report of this app yet.
          </p>
        )}
        {sorted.map((s) => (
          <DropdownMenuItem
            key={s.id}
            onSelect={() => navigate(`/reports/${scanId}/compare/${s.id}`)}
          >
            <span className="font-mono text-xs text-muted">#{s.id}</span>
            <span>{shortDate(s.finished_at ?? s.created_at)}</span>
            <span className="text-muted">{reportKindLabel(s.kind)}</span>
            {s.id === previousId && <span className="ml-auto text-xs text-muted">Previous</span>}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
