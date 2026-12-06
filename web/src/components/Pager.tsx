// Pager: the Previous / Next form of the list footer, with "11–20 of 176" on the right and the
// Rows picker on the left. Hidden when everything fits on one page and the list is too short for
// the picker to change that. The parent keeps the page number (0-based) and asks the API for that
// slice.
// Uses: ListFooter, ui/button, lucide-react. Used by: App Overview (open issues).
import { ChevronLeft, ChevronRight } from 'lucide-react'
import { ListFooter, useRowsMatter } from '@/components/ListFooter'
import { Button } from '@/components/ui/button'

export function Pager({
  page,
  size,
  total,
  onPage,
  noun,
  rows,
}: {
  page: number
  size: number
  total: number
  onPage: (page: number) => void
  /** What the list holds, for the buttons' names ("issues"). */
  noun: string
  /** The list's own page size (see ListFooter). */
  rows?: number
}) {
  const rowsMatter = useRowsMatter(rows, total)
  if (total <= size && !rowsMatter) return null
  const last = Math.max(0, Math.ceil(total / size) - 1)
  const from = page * size + 1
  const to = Math.min(total, (page + 1) * size)
  return (
    <ListFooter label={`Pages of ${noun}`} rows={rows} count={`${from}–${to} of ${total}`}>
      <Button
        variant="secondary"
        size="sm"
        disabled={page <= 0}
        onClick={() => onPage(page - 1)}
        aria-label={`Previous ${size} ${noun}`}
      >
        <ChevronLeft className="size-4" aria-hidden />
        Previous
      </Button>
      <Button
        variant="secondary"
        size="sm"
        disabled={page >= last}
        onClick={() => onPage(page + 1)}
        aria-label={`Next ${size} ${noun}`}
      >
        Next
        <ChevronRight className="size-4" aria-hidden />
      </Button>
    </ListFooter>
  )
}
