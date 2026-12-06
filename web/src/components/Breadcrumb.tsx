// Breadcrumb: the one trail style ("Greenleaf › Overview › Security"): small muted links split
// by chevrons, the current page last in the text colour. Every step but the last is a link: a step
// with no page behind it (a sidebar group name) is dropped. It lives in the header strip.
// Uses: react-router, lucide-react. Used by: TopStrip (StripCrumbs).
import { ChevronRight } from 'lucide-react'
import { Fragment, type ReactNode } from 'react'
import { Link } from 'react-router'
import { cn } from '@/lib/utils'

export interface Crumb {
  label: ReactNode
  /** A link; the last crumb (the page you are on) has none. */
  to?: string
}

/** Only steps you can click back to: a step before the last that has no page behind it is dropped. */
export function liveCrumbs(items: Crumb[]): Crumb[] {
  return items.filter((c, i) => i === items.length - 1 || c.to)
}

export function Breadcrumb({ items: all, className }: { items: Crumb[]; className?: string }) {
  const items = liveCrumbs(all)
  return (
    <nav
      aria-label="Breadcrumb"
      data-no-print
      className={cn('flex min-w-0 items-center gap-1.5 text-body text-muted', className)}
    >
      {items.map((c, i) => (
        <Fragment key={i}>
          {i > 0 && <ChevronRight className="size-3.5 shrink-0" aria-hidden />}
          {c.to ? (
            <Link to={c.to} className="truncate no-underline hover:text-fg">
              {c.label}
            </Link>
          ) : (
            <span
              aria-current={i === items.length - 1 ? 'page' : undefined}
              className={cn('truncate', i === items.length - 1 && 'font-medium text-fg')}
            >
              {c.label}
            </span>
          )}
        </Fragment>
      ))}
    </nav>
  )
}
