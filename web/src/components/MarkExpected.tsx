// MarkExpected: the "Mark as expected" action at the end of a result row, and "Bring back" on one
// already marked: an icon-only button in the row's reserved column. It shows on row hover and
// keyboard focus (`group/row`) and always where there's no hover (touch); only its opacity changes,
// so nothing on the row moves, and its tooltip says what it does. An issue panel shows the same
// action as a labelled button (`labelled`). Marking takes the row away at once (onGone) with an Undo
// toast, and puts it back if the server refuses; the lists refresh behind it.
// Uses: api/expected, ui/button, ui/tooltip, sonner, lucide-react.
// Used by: IssueRow, ResultRow, report (FindingRow, FindingBody), pages/app/ExposurePage,
// pages/monitoring/MonitorRows.
import { RotateCcw, ThumbsUp } from 'lucide-react'
import { toast } from 'sonner'
import { setIssuesExpected } from '@/api/expected'
import { Button } from '@/components/ui/button'
import { Tooltip } from '@/components/ui/tooltip'
import { cn, errorText } from '@/lib/utils'

export const MARK_TIP =
  'Mark as expected: this is fine for us, stop flagging it. It leaves the open lists, scores and alerts and stays hidden on later scans, until you bring it back.'
export const BACK_TIP = 'Put it back with the open results.'

/** Hidden until the row is hovered or holds the focus, in space the row keeps for it. */
const REVEAL =
  'opacity-0 transition-opacity duration-150 group-hover/row:opacity-100 group-focus-within/row:opacity-100 focus-visible:opacity-100 motion-reduce:transition-none [@media(hover:none)]:opacity-100'

export type OnGone = (gone: boolean) => void
type SetExpected = (expected: boolean) => Promise<void>

/** Marks, with the row gone at once and an Undo on the toast. */
export function markWithUndo(set: SetExpected, onGone: OnGone) {
  onGone(true)
  set(true).then(
    () =>
      toast.success('Marked as expected', {
        action: {
          label: 'Undo',
          onClick: () =>
            set(false).then(
              () => onGone(false),
              (e: unknown) => toast.error(errorText(e)),
            ),
        },
      }),
    (e: unknown) => {
      onGone(false)
      toast.error(errorText(e))
    },
  )
}

/** Brings a marked one back: it leaves the expected list at once. */
export function bringBack(set: SetExpected, onGone: OnGone) {
  onGone(true)
  set(false).then(
    () => toast('Back with the open results'),
    (e: unknown) => {
      onGone(false)
      toast.error(errorText(e))
    },
  )
}

/** Both actions: an icon alone on a row, icon and words in the panel. */
export function RowAction({
  back = false,
  onClick,
  className,
  labelled = false,
}: {
  /** Bring back, instead of Mark as expected. */
  back?: boolean
  onClick: () => void
  className?: string
  /** A labelled button that's always shown, for the panel. */
  labelled?: boolean
}) {
  const Icon = back ? RotateCcw : ThumbsUp
  const name = back ? 'Bring back' : 'Mark as expected'
  const press = (e: React.MouseEvent) => {
    e.preventDefault()
    e.stopPropagation() // a row opens on a click anywhere on it
    onClick()
  }
  return (
    <span data-no-print className={cn('inline-flex shrink-0', className)}>
      <Tooltip content={back ? BACK_TIP : MARK_TIP}>
        {labelled ? (
          <Button type="button" size="sm" variant="secondary" onClick={press}>
            <Icon aria-hidden /> {name}
          </Button>
        ) : (
          <Button
            type="button"
            size="icon"
            variant="ghost"
            aria-label={name}
            className={cn(REVEAL, 'text-muted hover:text-fg [&_svg]:size-[1.125rem]')}
            onClick={press}
          >
            <Icon aria-hidden />
          </Button>
        )}
      </Tooltip>
    </span>
  )
}

/** The action for issues, by id. A report row passes every finding it stands for. */
export function IssueExpectedAction({
  ids,
  status,
  onGone,
  className,
  labelled,
}: {
  ids: number[]
  /** The row's status: open can be marked, expected can be brought back, the rest neither. */
  status: string
  onGone: OnGone
  className?: string
  labelled?: boolean
}) {
  const set: SetExpected = (expected) => setIssuesExpected(ids, expected)
  if (status === 'open')
    return (
      <RowAction
        className={className}
        labelled={labelled}
        onClick={() => markWithUndo(set, onGone)}
      />
    )
  if (status === 'expected')
    return (
      <RowAction
        back
        className={className}
        labelled={labelled}
        onClick={() => bringBack(set, onGone)}
      />
    )
  return null
}
