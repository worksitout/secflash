// ThreatsFooter: the shared list footer for a Threats list that loads a page at a time:
// "Showing 50 of 5,304 advisories", Load more while there is more, and the Rows picker. Nothing
// when the whole list is on screen and it is too short for the picker to matter. Put it inside
// the list's card, as its last row.
// Uses: components/ListFooter, lib/pageSize, ui/button, lucide-react.
// Used by: ThreatsPage, ThreatAdvisories.
import { ChevronDown } from 'lucide-react'
import { ListFooter, useRowsMatter } from '@/components/ListFooter'
import { Button } from '@/components/ui/button'
import { LIST_ROWS } from '@/lib/pageSize'

export function ThreatsFooter({
  shown,
  total,
  what,
  more,
  loading,
}: {
  shown: number
  total: number
  /** What the rows are, plural: "packages", "advisories". */
  what: string
  /** Loads the next page; absent when everything is loaded. */
  more?: () => void
  loading?: boolean
}) {
  const rowsMatter = useRowsMatter(LIST_ROWS.threats, shown)
  if (shown >= total && !rowsMatter) return null
  const count = `Showing ${shown.toLocaleString('en-US')} of ${total.toLocaleString('en-US')} ${what}`
  return (
    <ListFooter rows={LIST_ROWS.threats} count={count}>
      {more && shown < total && (
        <Button variant="secondary" size="sm" disabled={loading} onClick={more}>
          <ChevronDown aria-hidden />
          {loading ? 'Loading...' : 'Load more'}
        </Button>
      )}
    </ListFooter>
  )
}
