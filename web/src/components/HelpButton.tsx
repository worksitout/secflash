// HelpButton: the "?" at the right end of the header strip. A Lucide CircleHelp icon button,
// labelled "Docs", that opens the docs page for the screen you are on (lib/docsForRoute), or the
// docs front page when that screen has none. Not shown inside the docs themselves.
// Uses: react-router, lucide-react, ui/tooltip, lib/docsForRoute. Used by: TopStrip.
import { CircleHelp } from 'lucide-react'
import { Link, useLocation } from 'react-router'
import { Tooltip } from '@/components/ui/tooltip'
import { docsHref } from '@/lib/docsForRoute'

export function HelpButton() {
  const { pathname } = useLocation()
  if (pathname === '/docs' || pathname.startsWith('/docs/')) return null
  return (
    <Tooltip content="Docs" side="bottom">
      <Link
        to={docsHref(pathname)}
        aria-label="Docs"
        className="flex size-8 shrink-0 items-center justify-center rounded-md text-muted no-underline hover:bg-hover hover:text-fg"
      >
        <CircleHelp className="size-4" aria-hidden />
      </Link>
    </Tooltip>
  )
}
