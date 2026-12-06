// PublicDocsApp: the public docs on the website, from the same content as the in-app /docs. The
// top bar, the docs' page list on the left, and the page: /docs is the front page, /docs/<pageId>
// a page (the same ids as the app, so links match). No login, no API, no app sidebar. PublicDocs
// turns links into the dashboard into plain words (docs/docsSite).
// Uses: react-router, docs/DocsNav, docs/docsSite, ui/sonner, docs-site (PublicTopBar,
// PublicDocsPage). Used by: docs-site/main.tsx, PublicDocsApp.test.
import { Navigate, Route, Routes } from 'react-router'
import { Toaster } from '@/components/ui/sonner'
import { DocsNav } from '@/pages/docs/DocsNav'
import { PublicDocs } from '@/pages/docs/docsSite'
import { PublicDocsHome, PublicDocsPage } from './PublicDocsPage'
import { PublicTopBar } from './PublicTopBar'

export function PublicDocsApp() {
  return (
    <PublicDocs.Provider value>
      <PublicTopBar />
      <div className="flex min-h-full">
        {/* The outer box keeps the layout width; the list itself stays put while the page scrolls. */}
        <div className="hidden w-(--sidebar-width) shrink-0 lg:block">
          <aside className="fixed top-(--top-bars) left-0 flex h-[calc(100vh-var(--top-bars))] w-(--sidebar-width) flex-col border-r border-line bg-sidebar">
            <DocsNav className="min-h-0 flex-1 overflow-y-auto px-3 pt-4 pb-4" />
          </aside>
        </div>
        <main className="min-w-0 flex-1 px-10 py-8">
          <Routes>
            <Route path="/docs" element={<PublicDocsHome />} />
            <Route path="/docs/:pageId" element={<PublicDocsPage />} />
            <Route path="*" element={<Navigate to="/docs" replace />} />
          </Routes>
        </main>
      </div>
      <Toaster />
    </PublicDocs.Provider>
  )
}
