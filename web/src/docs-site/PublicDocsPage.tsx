// The public docs' pages: the front page (/docs: the map of the docs) and one page
// (/docs/:pageId) under a "Docs › section" breadcrumb, read the same way as in the app
// (DocsReader). An old address opens where its page or section is now; any other unknown id
// says so, with a way back to the docs.
// Uses: Breadcrumb, docs/* (content, redirects, DocsMap, DocsReader), react-router.
// Used by: docs-site/PublicDocsApp.
import { Navigate, useLocation, useParams, Link } from 'react-router'
import { Breadcrumb } from '@/components/Breadcrumb'
import { DOC_PAGES, docHas } from '@/pages/docs/content'
import { docRedirect } from '@/pages/docs/content/redirects'
import { DocsMap } from '@/pages/docs/DocsMap'
import { DocsReader, docGroupOf } from '@/pages/docs/DocsReader'

export function PublicDocsHome() {
  return (
    <div className="mx-auto max-w-[78rem]">
      <DocsMap />
    </div>
  )
}

export function PublicDocsPage() {
  const { pageId } = useParams()
  const hash = decodeURIComponent(useLocation().hash.slice(1))
  const page = DOC_PAGES.find((p) => p.id === pageId)

  const moved = docRedirect(pageId ?? '', hash, docHas)
  if (moved) return <Navigate to={moved} replace />

  if (!page)
    return (
      <div className="surface mx-auto max-w-[61rem] rounded-lg border border-line px-10 py-9">
        <h1 className="text-[2rem] leading-tight">Docs page not found</h1>
        <p className="mt-2 text-base text-muted">
          The docs have no page at this address. It may have been renamed.
        </p>
        <Link to="/docs" className="mt-5 inline-block text-info-text underline underline-offset-4">
          Open the docs
        </Link>
      </div>
    )

  const group = docGroupOf(page)
  return (
    <div className="mx-auto max-w-[78rem]">
      <Breadcrumb
        items={[{ label: 'Docs', to: '/docs' }, { label: group?.label ?? page.label }]}
        className="mb-3"
      />
      <DocsReader page={page} />
    </div>
  )
}
