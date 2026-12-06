// DocsSidebar: the docs rail. The wordmark in the header band, the "Documentation" title (a link
// to the docs front page), the search button (⌘K / Ctrl+K), then the page list (DocsNav).
// Uses: Sidebar (Frame, Wordmark), ui/search, CommandBar (shortcutLabel), DocsSearch, DocsNav,
// react-router. Used by: ShellLayout (/docs).
import { useCallback, useState } from 'react'
import { Link } from 'react-router'
import { shortcutLabel } from '@/components/CommandBar'
import { Frame, Wordmark } from '@/components/Sidebar'
import { SearchTrigger } from '@/components/ui/search'
import { DocsNav } from '@/pages/docs/DocsNav'
import { DocsSearch, useSearchShortcut } from '@/pages/docs/DocsSearch'

export function DocsSidebar() {
  const [searchOpen, setSearchOpen] = useState(false)
  useSearchShortcut(useCallback(() => setSearchOpen(true), []))

  return (
    <Frame collapsible={false} header={<Wordmark />}>
      {/* shrink-0: the long page list below must never squash the title and search. */}
      <div className="shrink-0 px-3 pt-4 pb-3">
        <h2 className="mb-3 px-1 font-heading text-sm font-extrabold">
          <Link to="/docs" className="text-fg no-underline hover:text-accent">
            Documentation
          </Link>
        </h2>
        <SearchTrigger
          text="Search docs"
          shortcut={shortcutLabel()}
          onClick={() => setSearchOpen(true)}
          aria-haspopup="dialog"
        />
      </div>

      <DocsNav className="min-h-0 flex-1 overflow-y-auto px-3 pt-1 pb-4" />

      <DocsSearch open={searchOpen} onOpenChange={setSearchOpen} />
    </Frame>
  )
}
