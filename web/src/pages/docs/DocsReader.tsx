// DocsReader: one docs page under its breadcrumb: the article in a surfaced container (Issue codes
// has its own body), a right "On this page" TOC that tracks scrolling, and a footer with a vote and
// the previous/next page. An anchor in the address scrolls to that heading.
// Uses: docs/* (content, DocsArticle, IssueCodesArticle, DocsToc, useScrollSpy), react-router,
// lucide. Used by: pages/DocsPage (in the app), docs-site/PublicDocsPage (the public docs).
import { ChevronLeft, ChevronRight } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useLocation, useNavigate } from 'react-router'
import { cn } from '@/lib/utils'
import { DocsArticle } from './DocsArticle'
import { DocsToc } from './DocsToc'
import { IssueCodesArticle } from './IssueCodesArticle'
import { DOC_GROUPS, DOC_PAGES, type DocGroup, type DocPage } from './content'
import { useScrollSpy } from './useScrollSpy'

function scrollToId(id: string) {
  document.getElementById(id)?.scrollIntoView({ behavior: 'smooth', block: 'start' })
}

/** The sidebar section a page is listed under. */
export function docGroupOf(page: DocPage): DocGroup | undefined {
  return DOC_GROUPS.find((g) => g.pages.some((p) => p.id === page.id))
}

export function DocsReader({ page }: { page: DocPage }) {
  const navigate = useNavigate()
  const index = DOC_PAGES.findIndex((p) => p.id === page.id)
  const prev = index > 0 ? DOC_PAGES[index - 1] : null
  const next = index < DOC_PAGES.length - 1 ? DOC_PAGES[index + 1] : null
  const group = docGroupOf(page)

  const headingIds = useMemo(() => page.blocks.filter((b) => !b.fold).map((b) => b.id), [page])
  const activeHeading = useScrollSpy(headingIds)
  // A link with an anchor (/docs/issue-codes#SF-SEC-307) lands on that heading or code.
  const hash = decodeURIComponent(useLocation().hash.slice(1))
  useEffect(() => {
    if (hash) document.getElementById(hash)?.scrollIntoView?.({ block: 'start' })
  }, [hash, page.id])

  function goTo(id: string) {
    navigate(`/docs/${id}`)
    window.scrollTo({ top: 0 })
  }

  return (
    <div className="flex gap-8">
      <div className="min-w-0 flex-1">
        <div className="surface max-w-[61rem] rounded-lg border border-line px-10 pt-9 pb-8">
          {page.id === 'issue-codes' ? (
            <IssueCodesArticle marked={hash || null} group={group} />
          ) : (
            <DocsArticle page={page} group={group} />
          )}
        </div>

        <footer className="mt-8 max-w-[61rem]">
          <div className="mb-5 flex items-center gap-3 text-sm">
            <span className="text-muted">Was this helpful?</span>
            <HelpfulVote />
          </div>
          <div className="flex gap-3">
            {prev && <PageLink dir="prev" label={prev.label} onClick={() => goTo(prev.id)} />}
            {next && <PageLink dir="next" label={next.label} onClick={() => goTo(next.id)} />}
          </div>
        </footer>
      </div>

      <DocsToc blocks={page.blocks} activeId={activeHeading} onJump={scrollToId} />
    </div>
  )
}

function HelpfulVote() {
  const [vote, setVote] = useState<'yes' | 'no' | null>(null)
  if (vote) return <span className="text-muted">Thanks for the feedback.</span>
  return (
    <div className="flex gap-2">
      {(['yes', 'no'] as const).map((v) => (
        <button
          key={v}
          type="button"
          onClick={() => setVote(v)}
          className="rounded-md border border-line bg-raised px-3 py-1 text-sm text-fg hover:bg-hover"
        >
          {v === 'yes' ? 'Yes' : 'No'}
        </button>
      ))}
    </div>
  )
}

function PageLink({
  dir,
  label,
  onClick,
}: {
  dir: 'prev' | 'next'
  label: string
  onClick: () => void
}) {
  const isNext = dir === 'next'
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        'surface flex min-w-0 flex-1 items-center gap-3 rounded-lg border border-line px-4 py-3.5 text-left transition-colors hover:border-accent-line',
        isNext && 'flex-row-reverse text-right',
      )}
    >
      {isNext ? (
        <ChevronRight className="size-4 shrink-0 text-accent" aria-hidden />
      ) : (
        <ChevronLeft className="size-4 shrink-0 text-accent" aria-hidden />
      )}
      <span className="min-w-0">
        <span className="block text-xs font-semibold tracking-[0.06em] text-accent uppercase">
          {isNext ? 'Next' : 'Previous'}
        </span>
        <span className="block truncate text-[0.9375rem] font-medium text-fg">{label}</span>
      </span>
    </button>
  )
}
