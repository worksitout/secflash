// ListFooter: the one strip under every list that loads more or pages. It is the list's last row
// (put it inside the list's card): a step off the rows' background, "Rows" on the left (how many
// the list loads at a time: 25, 50 or 100, remembered for the whole app in lib/pageSize), the
// button in the middle and the count ("Showing 50 of 642") on the right. LoadMoreFooter is the
// "Load more" form; Pager (components/Pager.tsx) is the Previous / Next form.
// A list that isn't its card's last block passes `square`, so the strip keeps square corners.
// Uses: lib/pageSize, ui/select, ui/button, lucide-react, lib/utils. Used by: Issues, Alerts,
// Reports, Threats, Logs, the Inventory tables (app and server), the Cloud lists, Pager.
import { ChevronDown } from 'lucide-react'
import { type ReactNode, useId } from 'react'
import { Button } from '@/components/ui/button'
import { Select } from '@/components/ui/select'
import { rowChoices, setPageSize, usePageSize } from '@/lib/pageSize'
import { cn } from '@/lib/utils'

/** The quiet "Rows 25" picker at the footer's left end. `fallback` is the list's own default. */
function RowsPicker({ fallback }: { fallback: number }) {
  const id = useId()
  const size = usePageSize(fallback)
  return (
    <span className="flex items-center gap-2 text-meta text-muted">
      <label htmlFor={id}>Rows</label>
      <Select
        id={id}
        size="sm"
        className="w-[4.5rem] tabular-nums"
        value={size}
        onValueChange={(v) => setPageSize(Number(v))}
        options={rowChoices(fallback, size).map((n) => ({ value: n, label: String(n) }))}
      />
    </span>
  )
}

/** Whether a list of `count` rows is long enough for the Rows picker to change anything: longer
 *  than the smallest size on offer. A footer stays for it even when nothing is left to load, so
 *  a viewer who picked 100 can go back to 25. */
export function useRowsMatter(rows: number | undefined, count: number): boolean {
  const size = usePageSize(rows ?? 0)
  return rows !== undefined && count > Math.min(...rowChoices(rows, size))
}

export function ListFooter({
  children,
  count,
  label,
  rows,
  square = false,
}: {
  /** The middle: the button or buttons. */
  children?: ReactNode
  /** The right end: how much of the list is on screen. */
  count: ReactNode
  /** The strip's accessible name, when it is a navigation ("Pages of issues"). */
  label?: string
  /** The list's own page size: shows the Rows picker, which starts on it. */
  rows?: number
  /** The strip isn't the card's last block: no rounded bottom corners. */
  square?: boolean
}) {
  const Tag = label ? 'nav' : 'div'
  return (
    <Tag
      aria-label={label}
      data-list-footer
      className={cn(
        'grid min-h-12 grid-cols-[1fr_auto_1fr] items-center gap-4 border-t border-line bg-subhead px-5 py-2',
        !square && 'rounded-b-lg',
      )}
    >
      <span className="justify-self-start">
        {rows !== undefined && <RowsPicker fallback={rows} />}
      </span>
      <span className="flex items-center gap-2">{children}</span>
      <span className="justify-self-end text-meta text-muted tabular-nums" aria-live="polite">
        {count}
      </span>
    </Tag>
  )
}

/** "Load more" with "Showing x of y". Renders nothing once the whole list is on screen, unless a
 *  `note` still has something to say (a list that stops at a cap) or the list is long enough for
 *  the Rows picker to matter. */
export function LoadMoreFooter({
  shown,
  total,
  more,
  busy = false,
  onMore,
  note,
  rows,
  square,
}: {
  shown: number
  /** The whole list's size, when the API tells it. */
  total?: number
  more: boolean
  busy?: boolean
  onMore: () => void
  note?: string
  /** The list's own page size (see ListFooter). */
  rows?: number
  /** See ListFooter. */
  square?: boolean
}) {
  const rowsMatter = useRowsMatter(rows, shown)
  if (!more && !note && !rowsMatter) return null
  const count = total === undefined ? `Showing ${shown}` : `Showing ${shown} of ${total}`
  return (
    <ListFooter rows={rows} square={square} count={note ? `${count}; ${note}` : count}>
      {more && (
        <Button variant="secondary" size="sm" disabled={busy} onClick={onMore}>
          <ChevronDown aria-hidden />
          {busy ? 'Loading...' : 'Load more'}
        </Button>
      )}
    </ListFooter>
  )
}
