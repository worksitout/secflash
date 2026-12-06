// ActiveMark: the small brand-yellow dot on the active nav item (a fill, never a border), with an
// ink ring in light so it stays visible on white (tokens.css --active-mark, --active-mark-ring).
// Decorative: the state itself is in aria-current, the state-on fill and the weight.
// Uses: src/lib/utils. Used by: Sidebar, DocsNav, app settingsLayout.
import { cn } from '@/lib/utils'

export function ActiveMark({ className }: { className?: string }) {
  return (
    <span
      aria-hidden
      data-active-mark
      className={cn(
        'size-1.5 shrink-0 rounded-full bg-active-mark ring-1 ring-active-mark-ring',
        className,
      )}
    />
  )
}
