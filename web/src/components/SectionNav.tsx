// SectionNav: a page's second sidebar, a narrow sticky column of its sections on the left of the
// content, on its own card surface, in optional groups with an uppercase heading. Each entry is
// its logo or icon, its name and at its right edge what is open in it: a count (with a severity
// dot when the count is issues), the ok mark when there is nothing to fix, or the couldn't-check
// mark. The open entry has the main sidebar's "on" look (state-on) and aria-current. Entries are buttons in a nav: Tab and Enter work,
// and the arrow keys, Home and End move between them. SectionLayout puts it beside the content.
// `compact` (Settings → MCP, which already sits beside the Settings sidebar) makes the column
// narrower and its text a step smaller, so the content gets the room. Pages keep the open section
// in the URL.
// Uses: ui/active-mark, SeverityBadge (SeverityDot), lucide-react, lib/utils.
// Used by: CloudSections, InventoryPage, AlertsPage, McpPage.
import { CircleCheck, TriangleAlert } from 'lucide-react'
import type { KeyboardEvent, ReactNode } from 'react'
import { SeverityDot } from '@/components/SeverityBadge'
import { ActiveMark } from '@/components/ui/active-mark'
import { cn } from '@/lib/utils'

export interface SectionItem {
  id: string
  label: string
  /** A logo or icon before the name (a Logo with size="sm", or a Lucide icon). */
  icon?: ReactNode
  count?: number
  /** What the count counts, for screen readers ("to fix", "waiting"). */
  countLabel?: string
  /** The count is issues: a dot in the worst severity's colour before it. */
  severity?: string
  /** Nothing to fix: the ok mark in place of a count. */
  ok?: boolean
  /** It couldn't be checked: the warning mark in place of a count. */
  unchecked?: boolean
}

export interface SectionGroup {
  label?: string
  items: SectionItem[]
}

function Edge({ item, active }: { item: SectionItem; active: boolean }) {
  if (item.count !== undefined && item.count > 0)
    return (
      <span
        className="ml-auto inline-flex shrink-0 items-center gap-1.5"
        aria-label={item.countLabel ? `${item.count} ${item.countLabel}` : String(item.count)}
      >
        {item.severity && <SeverityDot severity={item.severity} />}
        <span aria-hidden className="font-mono text-xs text-muted tabular-nums">
          {item.count}
        </span>
      </span>
    )
  if (item.unchecked)
    return (
      <TriangleAlert
        role="img"
        className="ml-auto size-3.5 shrink-0 text-medium"
        aria-label="Couldn’t check"
      />
    )
  if (item.ok)
    return (
      <CircleCheck
        role="img"
        className="ml-auto size-3.5 shrink-0 text-ok"
        aria-label="Nothing to fix"
      />
    )
  if (item.count === 0)
    return <span className="ml-auto font-mono text-xs text-muted tabular-nums">0</span>
  return active ? <ActiveMark className="ml-auto" /> : null
}

/** Up, Down, Home and End move the focus between the entries; Tab still walks through them. */
function moveFocus(e: KeyboardEvent<HTMLElement>) {
  const keys = ['ArrowDown', 'ArrowUp', 'Home', 'End']
  if (!keys.includes(e.key)) return
  const buttons = Array.from(e.currentTarget.querySelectorAll<HTMLButtonElement>('button'))
  const at = buttons.indexOf(document.activeElement as HTMLButtonElement)
  if (at < 0) return
  e.preventDefault()
  const last = buttons.length - 1
  const next =
    e.key === 'Home'
      ? 0
      : e.key === 'End'
        ? last
        : e.key === 'ArrowDown'
          ? Math.min(last, at + 1)
          : Math.max(0, at - 1)
  buttons[next].focus()
}

export function SectionNav({
  label,
  groups,
  active,
  onPick,
  compact = false,
}: {
  /** The nav's name for screen readers ("Inventory sections"). */
  label: string
  groups: SectionGroup[]
  active: string
  onPick: (id: string) => void
  /** Narrower entries with smaller text: pair it with SectionLayout's `compact`. */
  compact?: boolean
}) {
  return (
    <nav
      aria-label={label}
      onKeyDown={moveFocus}
      className="surface sticky top-[calc(var(--sticky-top)+1.5rem)] self-start rounded-lg border border-line p-2"
    >
      {groups.map((group, i) => (
        <div key={group.label ?? i} className={cn(i > 0 && 'pt-4')}>
          {group.label && (
            <div
              className={cn(
                'pt-1 pb-1.5 text-xs font-medium tracking-wider text-muted uppercase',
                compact ? 'px-2.5' : 'px-3',
              )}
            >
              {group.label}
            </div>
          )}
          <ul className="space-y-1">
            {group.items.map((item) => {
              const on = item.id === active
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    aria-current={on ? 'page' : undefined}
                    onClick={() => onPick(item.id)}
                    className={cn(
                      'flex w-full cursor-pointer items-center rounded-md text-left font-medium transition-colors [&_svg]:shrink-0',
                      compact ? 'h-8 gap-2 px-2.5 text-table' : 'h-9 gap-3 px-3 text-sm',
                      on ? 'state-on' : 'text-fg hover:bg-active-hover active:bg-active-press',
                    )}
                  >
                    {item.icon}
                    <span className="min-w-0 truncate">{item.label}</span>
                    {/* The space keeps the accessible name "Domains 4", not "Domains4". */}{' '}
                    <Edge item={item} active={on} />
                  </button>
                </li>
              )
            })}
          </ul>
        </div>
      ))}
    </nav>
  )
}

/** A page's reading width (max-w-6xl) plus the second sidebar's column and gap. */
export const SIDE_WIDTH = 'max-w-[88.5rem]'

/** The second sidebar beside the open section's content; `compact` narrows its column and gap. */
export function SectionLayout({
  nav,
  children,
  compact = false,
}: {
  nav: ReactNode
  children: ReactNode
  compact?: boolean
}) {
  return (
    <div
      className={cn(
        'grid items-start',
        compact ? 'grid-cols-[12.5rem_minmax(0,1fr)] gap-6' : 'grid-cols-[14rem_minmax(0,1fr)] gap-10',
      )}
    >
      {nav}
      <div className="min-w-0">{children}</div>
    </div>
  )
}
