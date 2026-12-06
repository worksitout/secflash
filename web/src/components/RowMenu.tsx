// RowMenu: the one menu an app or report row has. A row lists its actions once
// (`RowAction[]`); RowMenu opens them on a right-click, the menu key or Shift+F10 anywhere on the
// row, and RowMenuButton shows the same list on the row's ⋯ button. Nothing is reachable by
// right-click only. An action marked `admin` is hidden for a member; one marked `hide` doesn't
// apply to this row.
// InlineName is the rename field a row shows in place of its name: Enter saves, Escape or leaving
// the field cancels.
// Uses: ui/dropdown-menu, ui/context-menu, ui/button, AdminOnly (useIsAdmin), lucide-react.
// Used by: rowActions (so AppAccordion, ScanRow).
import { Ellipsis, type LucideIcon } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { useIsAdmin } from '@/components/AdminOnly'
import { Button } from '@/components/ui/button'
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from '@/components/ui/context-menu'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { cn } from '@/lib/utils'

export type RowAction = {
  id: string
  label: string
  icon: LucideIcon
  /** Runs when picked. */
  onSelect?: () => void
  /** Or goes to this address. */
  to?: string
  /** Red: it moves something to Trash. */
  danger?: boolean
  /** Admins only: not shown to a member. */
  admin?: boolean
  /** Doesn't apply to this row. */
  hide?: boolean
}

type Parts = { Item: React.ElementType; Separator: React.ElementType }

function useShown(actions: RowAction[]): RowAction[] {
  const admin = useIsAdmin()
  return actions.filter((a) => !a.hide && (admin || !a.admin))
}

/** The items, danger ones last behind a line, the same for both triggers. */
function Items({ actions, Item, Separator }: { actions: RowAction[] } & Parts) {
  const calm = actions.filter((a) => !a.danger)
  const danger = actions.filter((a) => a.danger)
  const one = (a: RowAction) => (
    <Item
      key={a.id}
      asChild={Boolean(a.to)}
      onSelect={a.onSelect}
      className={cn(a.danger && 'text-critical')}
    >
      {a.to ? (
        <Link to={a.to} className="text-fg no-underline">
          <a.icon aria-hidden /> {a.label}
        </Link>
      ) : (
        <>
          <a.icon aria-hidden /> {a.label}
        </>
      )}
    </Item>
  )
  return (
    <>
      {calm.map(one)}
      {calm.length > 0 && danger.length > 0 && <Separator />}
      {danger.map(one)}
    </>
  )
}

/** The ⋯ button of a row, opening its actions. */
export function RowMenuButton({ actions, label }: { actions: RowAction[]; label: string }) {
  const shown = useShown(actions)
  if (shown.length === 0) return null
  return (
    <DropdownMenu modal={false}>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" aria-label={label} className="size-8">
          <Ellipsis aria-hidden />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <Items actions={shown} Item={DropdownMenuItem} Separator={DropdownMenuSeparator} />
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/** Wraps a row so a right-click, the menu key or Shift+F10 on it opens the same actions. */
export function RowMenu({
  actions,
  children,
}: {
  actions: RowAction[]
  children: React.ReactNode
}) {
  const shown = useShown(actions)
  if (shown.length === 0) return <>{children}</>
  return (
    <ContextMenu>
      <ContextMenuTrigger asChild>{children}</ContextMenuTrigger>
      <ContextMenuContent>
        <Items actions={shown} Item={ContextMenuItem} Separator={ContextMenuSeparator} />
      </ContextMenuContent>
    </ContextMenu>
  )
}

/** The rename field in place of a row's name. Enter saves (an empty or unchanged name cancels),
 * Escape or leaving the field cancels. */
export function InlineName({
  value,
  label,
  maxLength = 120,
  onSave,
  onCancel,
  className,
}: {
  value: string
  label: string
  maxLength?: number
  onSave: (name: string) => void
  onCancel: () => void
  className?: string
}) {
  const [text, setText] = useState(value)
  return (
    <input
      aria-label={label}
      autoFocus
      maxLength={maxLength}
      value={text}
      onChange={(e) => setText(e.target.value)}
      onFocus={(e) => e.currentTarget.select()}
      onBlur={onCancel}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => {
        e.stopPropagation()
        if (e.key === 'Escape') onCancel()
        if (e.key === 'Enter') {
          const next = text.trim()
          if (next && next !== value) onSave(next)
          else onCancel()
        }
      }}
      className={cn(
        'min-w-0 rounded-md border border-line bg-surface px-2 py-1 text-sm text-fg focus-visible:outline-2 focus-visible:outline-focus',
        className,
      )}
    />
  )
}
