// The one switch between the in-app docs and the public docs on the website. In the public build
// (docs-site/PublicDocsApp sets PublicDocs to true) a link into the dashboard has no page behind
// it, so it shows as its words only; links to other docs pages and to outside sites stay links.
// Uses: react. Used by: docs/inline (RichText links), docs/prose (LinkList), docs-site.
import { createContext, useContext } from 'react'

/** True inside the public docs site, false (the default) inside the app. */
export const PublicDocs = createContext(false)

/** Whether an address can be a link here: always in the app; in the public docs only docs pages
    and outside addresses (a dashboard path like /settings/keys has nothing to open). */
export function linkable(href: string, isPublic: boolean): boolean {
  if (!isPublic || !href.startsWith('/')) return true
  return href === '/docs' || href.startsWith('/docs/') || href.startsWith('/docs#')
}

/** linkable() for the docs this component is in. */
export function useLinkable(): (href: string) => boolean {
  const isPublic = useContext(PublicDocs)
  return (href) => linkable(href, isPublic)
}
