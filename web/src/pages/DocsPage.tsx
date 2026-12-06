// DocsPage (/docs/:pageId): one documentation page in the app. The page nav is the shell's
// DocsSidebar; here a breadcrumb that starts with Dashboard, then the page itself (DocsReader:
// article, "On this page" TOC, vote and previous/next). An old address opens where its page or
// section is now (content/redirects); any other unknown id shows NotFound.
// Uses: docs/* (content, redirects, DocsReader), react-router, NotFound, TopStrip.
// Used by: App.tsx.
import { Navigate, useLocation, useParams } from 'react-router'
import { StripCrumbs } from '@/components/TopStrip'
import { NotFound } from '@/components/NotFound'
import { DocsReader, docGroupOf } from '@/pages/docs/DocsReader'
import { DOC_PAGES, docHas } from '@/pages/docs/content'
import { docRedirect } from '@/pages/docs/content/redirects'

export function DocsPage() {
  const { pageId } = useParams()
  const hash = decodeURIComponent(useLocation().hash.slice(1))
  const page = DOC_PAGES.find((p) => p.id === pageId)

  // An old address (a page that moved, or a section that left its page) opens where it is now.
  const moved = docRedirect(pageId ?? '', hash, docHas)
  if (moved) return <Navigate to={moved} replace />

  if (!page)
    return (
      <NotFound
        title="Docs page not found"
        text="The docs have no page at this address. It may have been renamed."
        ways={[
          { to: '/docs', label: 'Open the docs' },
          { to: '/', label: 'Home' },
        ]}
      />
    )

  const group = docGroupOf(page)
  return (
    <div className="mx-auto max-w-[78rem]">
      <StripCrumbs
        items={[
          { label: 'Dashboard', to: '/' },
          { label: 'Docs', to: '/docs' },
          ...(group ? [{ label: group.label }] : []),
        ]}
      />
      <DocsReader page={page} />
    </div>
  )
}
