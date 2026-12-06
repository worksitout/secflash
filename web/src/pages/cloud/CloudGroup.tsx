// CloudGroup: the frame of the part open on the Cloud page (CloudSections): its heading, and on
// the same line its state at a glance (how many things to fix, nothing to fix, or couldn't check)
// with when it was last read. A part with nothing to show is that one line, with its reason in
// place of the state. What couldn't be checked is listed plainly under it. A part with no state
// (What the repos use, Not found) is its heading alone. StateMark is the state in a few words.
// Uses: hooks-cloud (types), Ago, EmptyState (StateNote), SolidLabel, lib/utils.
// Used by: CloudSections, AccountList, ServersList.
import type { ReactNode } from 'react'
import type { GroupState } from '@/api/hooks-cloud'
import { Ago } from '@/components/Ago'
import { StateNote } from '@/components/EmptyState'
import { SolidLabel } from '@/components/SolidLabel'
import { cn } from '@/lib/utils'

export interface GroupHead {
  state: GroupState
  to_fix?: number
  read_at?: string | null
  note?: string
  unchecked?: string[]
}

const MAX_UNCHECKED = 4

/** The state in a few words as a solid label, never colour alone: things to fix and couldn't
 * check in amber, nothing to fix in green. */
export function StateMark({
  state,
  toFix = 0,
  className,
}: {
  state: GroupState
  toFix?: number
  className?: string
}) {
  if (state === 'issues')
    return (
      <SolidLabel tone="medium" className={className}>
        {toFix} to fix
      </SolidLabel>
    )
  if (state === 'not_checked')
    return (
      <SolidLabel tone="medium" className={className}>
        Couldn’t check
      </SolidLabel>
    )
  if (state === 'clear')
    return (
      <SolidLabel tone="ok" className={className}>
        Nothing to fix
      </SolidLabel>
    )
  return null
}

function Unchecked({ lines }: { lines: string[] }) {
  if (lines.length === 0) return null
  const more = lines.length - MAX_UNCHECKED
  return (
    <ul aria-label="Couldn’t check" className="mt-3 flex flex-col gap-1.5">
      {lines.slice(0, MAX_UNCHECKED).map((line) => (
        <li key={line}>
          <StateNote tone="attention">Couldn’t check {line}</StateNote>
        </li>
      ))}
      {more > 0 && <li className="pl-6 text-body text-muted">and {more} more</li>}
    </ul>
  )
}

export function CloudGroup({
  id,
  title,
  head,
  readWord = 'Read',
  fact,
  mark,
  aside,
  children,
}: {
  id: string
  title: string
  /** The part's state; none for a part that has no state of its own (its heading alone). */
  head?: GroupHead
  /** The verb before the time: Read, Checked, Audited. */
  readWord?: string
  /** A count beside the title: "3 files". */
  fact?: string
  /** In place of the state mark, for a part that counts something other than issues. */
  mark?: ReactNode
  /** After the reason of a part with nothing to show: the one quiet link that fills it. */
  aside?: ReactNode
  children?: ReactNode
}) {
  const nothing = head?.state === 'nothing'
  return (
    <section aria-labelledby={id} data-state={head?.state}>
      <div className={cn('flex min-h-8 items-center justify-between gap-6', !nothing && 'mb-4')}>
        <div className="flex items-baseline gap-3">
          <h2 id={id} className="text-heading">
            {title}
          </h2>
          {fact && <span className="text-meta text-muted">{fact}</span>}
        </div>
        {nothing ? (
          <p className="flex items-center gap-3 text-body text-muted">
            {head.note}
            {aside}
          </p>
        ) : (
          head && (
            <div className="flex items-center gap-4 text-body">
              {head.read_at && (
                <Ago iso={head.read_at} prefix={`${readWord} `} className="text-meta text-muted" />
              )}
              {mark ?? <StateMark state={head.state} toFix={head.to_fix} />}
            </div>
          )
        )}
      </div>
      {!nothing && children}
      {!nothing && <Unchecked lines={head?.unchecked ?? []} />}
    </section>
  )
}
