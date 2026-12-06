// ExternalNavItem: a sidebar item that leaves the app (the Cyberwiki in Resources). Same look as the
// sidebar's own items (Sidebar's Item), opens in a new tab, with a small external-link mark after
// the label; on the collapsed rail it is the icon alone with the label as its tooltip.
// Uses: lucide-react, lib/sidebar, lib/utils. Used by: Sidebar (MainSidebar).
import { ExternalLink, type LucideIcon } from 'lucide-react'
import { useSidebarNarrow } from '@/lib/sidebar'
import { cn } from '@/lib/utils'

export function ExternalNavItem({
  href,
  label,
  Icon,
}: {
  href: string
  label: string
  Icon: LucideIcon
}) {
  const narrow = useSidebarNarrow()
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      title={narrow ? label : undefined}
      className={cn(
        'relative flex h-9 items-center gap-3 rounded-md px-3 text-sm font-medium text-fg no-underline transition-colors hover:bg-active-hover active:bg-active-press [&_svg]:shrink-0',
        narrow && 'justify-center gap-0',
      )}
    >
      <Icon className="size-4" aria-hidden />
      <span className={cn('truncate', narrow && 'sr-only')}>
        {label}
        <span className="sr-only"> (opens in a new tab)</span>
      </span>
      {!narrow && <ExternalLink className="ml-auto size-3.5 text-muted" aria-hidden />}
    </a>
  )
}
