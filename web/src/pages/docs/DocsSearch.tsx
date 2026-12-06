// DocsSearch: a command-palette modal (cmdk) for the docs — opens over the page (⌘K / Ctrl+K or
// the sidebar search button), fuzzy-filters every page and heading (look-up sections too), and on
// select navigates to the page and scrolls to the heading. Styled with the design tokens; cmdk
// handles the filtering. useSearchShortcut opens it on ⌘K / Ctrl+K.
// Uses: cmdk, react-router, content (DOC_GROUPS), lucide. Used by: DocsSidebar, docs-site.
import { Command } from 'cmdk'
import { FileText, Hash, Search } from 'lucide-react'
import { useEffect } from 'react'
import { useNavigate } from 'react-router'
import { DOC_GROUPS } from './content'

/** ⌘K / Ctrl+K calls `open` from anywhere on the page. */
export function useSearchShortcut(open: () => void) {
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        open()
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [open])
}

export function DocsSearch({
  open,
  onOpenChange,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
}) {
  const navigate = useNavigate()

  function go(pageId: string, headingId?: string) {
    onOpenChange(false)
    // The anchor in the address also opens a look-up section that is closed.
    navigate(`/docs/${pageId}${headingId ? `#${headingId}` : ''}`)
    if (headingId) {
      window.setTimeout(
        () =>
          document
            .getElementById(headingId)
            ?.scrollIntoView({ behavior: 'smooth', block: 'start' }),
        60,
      )
    }
  }

  return (
    <Command.Dialog
      open={open}
      onOpenChange={onOpenChange}
      label="Search documentation"
      overlayClassName="fixed inset-0 z-50 bg-overlay"
      contentClassName="surface fixed left-1/2 top-[14vh] z-50 w-[min(560px,92vw)] -translate-x-1/2 overflow-hidden rounded-xl border border-line shadow-2xl"
    >
      <div className="flex items-center gap-2 border-b border-line px-4">
        <Search className="size-4 shrink-0 text-accent" aria-hidden />
        <Command.Input
          placeholder="Search documentation…"
          className="flex-1 bg-transparent py-3.5 text-sm text-fg outline-none placeholder:text-muted"
        />
        <kbd className="rounded border border-line px-1.5 font-mono text-[0.6875rem] text-muted">
          Esc
        </kbd>
      </div>
      <Command.List className="max-h-[min(50vh,380px)] overflow-y-auto p-2">
        <Command.Empty className="px-3 py-8 text-center text-sm text-muted">
          No matches.
        </Command.Empty>
        {DOC_GROUPS.map((group) => (
          <Command.Group key={group.label} heading={group.label}>
            {group.pages.map((page) => [
              <Command.Item
                key={page.id}
                value={`${page.label} ${page.summary} ${page.keywords ?? ''}`}
                onSelect={() => go(page.id)}
                className="flex cursor-pointer items-center gap-2 rounded-md px-3 py-2 text-sm text-fg"
              >
                <FileText className="size-4 shrink-0 text-muted" aria-hidden />
                <span className="min-w-0 flex-1 truncate">{page.label}</span>
              </Command.Item>,
              ...page.blocks
                .filter((b) => b.level === 2)
                .map((b) => (
                  <Command.Item
                    key={`${page.id}#${b.id}`}
                    value={`${page.label} ${b.title}`}
                    onSelect={() => go(page.id, b.id)}
                    className="flex cursor-pointer items-center gap-2 rounded-md py-1.5 pr-3 pl-8 text-sm text-muted"
                  >
                    <Hash className="size-3.5 shrink-0" aria-hidden />
                    <span className="min-w-0 flex-1 truncate">{b.title}</span>
                  </Command.Item>
                )),
            ])}
          </Command.Group>
        ))}
      </Command.List>
    </Command.Dialog>
  )
}
