// PublicTopBar: the bar across the top of the public docs. The SecFlash logo (light or dark, as the
// app shows it) linking to the website home, "Docs" linking to the docs front page, the docs
// search (⌘K / Ctrl+K) and a link to the code on GitHub. data-top-bar puts the page under it.
// Uses: ui/search, docs/DocsSearch, react-router, lucide-react. Used by: docs-site/PublicDocsApp.
import { ExternalLink } from 'lucide-react'
import { useCallback, useState } from 'react'
import { Link } from 'react-router'
import { SearchTrigger } from '@/components/ui/search'
import { DocsSearch, useSearchShortcut } from '@/pages/docs/DocsSearch'

// PLACEHOLDER: the repository's real address once it is public (the website uses the same one).
export const GITHUB_URL = 'https://github.com/worksitout/secflash'

const isMac = () => typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform)

export function PublicTopBar() {
  const [searchOpen, setSearchOpen] = useState(false)
  useSearchShortcut(useCallback(() => setSearchOpen(true), []))
  const logo = `${import.meta.env.BASE_URL}brand/`

  return (
    <header
      data-top-bar
      className="fixed inset-x-0 top-0 z-40 flex h-(--top-bar) items-center gap-6 border-b border-line bg-sidebar px-6"
    >
      <div className="flex shrink-0 items-center gap-4">
        {/* The website's home, outside the docs. */}
        <a href="/" className="block w-fit" aria-label="SecFlash home">
          <img alt="" src={`${logo}secflash-logo-light.svg`} className="logo-on-light h-9 w-auto" />
          <img
            alt=""
            src={`${logo}secflash-logo-dark-yellowshield.svg`}
            className="logo-on-dark h-9 w-auto"
          />
        </a>
        <span aria-hidden className="h-6 border-l border-line" />
        <Link
          to="/docs"
          className="font-heading text-base font-extrabold text-fg no-underline hover:text-accent"
        >
          Docs
        </Link>
      </div>

      <SearchTrigger
        text="Search docs"
        shortcut={isMac() ? '⌘K' : 'Ctrl K'}
        onClick={() => setSearchOpen(true)}
        aria-haspopup="dialog"
        className="ml-auto w-72"
      />

      <a
        href={GITHUB_URL}
        target="_blank"
        rel="noopener noreferrer"
        className="inline-flex shrink-0 items-center gap-1.5 text-sm font-medium text-prose no-underline hover:text-fg"
      >
        GitHub
        <ExternalLink className="size-3.5" aria-hidden />
      </a>

      <DocsSearch open={searchOpen} onOpenChange={setSearchOpen} />
    </header>
  )
}
