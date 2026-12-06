// BulkBar: the header row of a selectable list. A select-all box for the rows on screen and how
// many there are; once something is ticked, "N selected", the actions passed in and Clear. Sticks
// to the top while the list scrolls. SelectBox is the row checkbox (with the mixed state). When the
// actions go away (Clear, or an action finished) while focus was on one, focus returns to the
// select-all box instead of falling to the page.
// Uses: ui/button, lib/useSelection, lib/utils. Used by: IssueList, IssuesPage, AlertsPage.
import { useEffect, useRef } from 'react'
import { Button } from '@/components/ui/button'
import type { Selection } from '@/lib/useSelection'
import { cn } from '@/lib/utils'

export function SelectBox({
  checked,
  mixed = false,
  label,
  onChange,
  className,
}: {
  checked: boolean
  mixed?: boolean
  label: string
  onChange: () => void
  className?: string
}) {
  const ref = useRef<HTMLInputElement>(null)
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = mixed
  }, [mixed])
  return (
    <input
      ref={ref}
      type="checkbox"
      aria-label={label}
      checked={checked}
      onChange={onChange}
      className={cn('size-4 shrink-0 cursor-pointer accent-brand', className)}
    />
  )
}

export function BulkBar({
  selection,
  shown,
  total,
  noun,
  children,
}: {
  selection: Selection
  /** Rows on screen (what select-all ticks). */
  shown: number
  /** All rows that match, when more than are on screen. */
  total?: number
  /** Singular word for a row: "issue", "alert". */
  noun: string
  /** The actions, shown once something is ticked. */
  children: React.ReactNode
}) {
  const n = selection.ids.length
  const plural = (k: number) => `${k} ${noun}${k === 1 ? '' : 's'}`
  const bar = useRef<HTMLDivElement>(null)
  const hadFocus = useRef(false)
  const focusAll = () => bar.current?.querySelector<HTMLInputElement>('input')?.focus()

  // An action that removes the buttons (the selection is cleared) would drop focus to <body>.
  useEffect(() => {
    if (n === 0 && hadFocus.current && document.activeElement === document.body) focusAll()
    hadFocus.current = false
  }, [n])

  return (
    <div
      ref={bar}
      onFocusCapture={() => (hadFocus.current = true)}
      onBlurCapture={(e) => {
        // Focus moved somewhere else on purpose. (A removed button blurs with no target: keep it.)
        const to = e.relatedTarget as Node | null
        if (to && !bar.current?.contains(to)) hadFocus.current = false
      }}
      role="toolbar"
      aria-label={`Bulk actions for ${noun}s`}
      className="sticky top-(--sticky-top) z-10 flex min-h-11 items-center gap-3 rounded-t-lg border-b border-line bg-card px-5 py-1.5 text-sm"
    >
      <SelectBox
        checked={selection.all}
        mixed={selection.some && !selection.all}
        label={selection.all ? 'Untick all' : `Select all ${plural(shown)} shown`}
        onChange={selection.toggleAll}
      />
      <span aria-live="polite" className={n ? 'font-medium' : 'text-muted'}>
        {n
          ? `${n} selected`
          : `${plural(shown)}${total !== undefined && total > shown ? ` shown of ${total}` : ''}`}
      </span>
      {n > 0 && (
        <>
          <span aria-hidden className="text-muted">
            ·
          </span>
          <div className="flex flex-wrap items-center gap-1">{children}</div>
          <Button
            variant="ghost"
            size="sm"
            className="ml-auto"
            onClick={() => {
              selection.clear()
              focusAll()
            }}
          >
            Clear
          </Button>
        </>
      )}
    </div>
  )
}
