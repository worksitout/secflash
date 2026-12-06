// DocsHome (/docs): the docs front page in the app: the breadcrumb, then the map of the docs
// (DocsMap: every sidebar category with its pages).
// Uses: TopStrip (StripCrumbs), docs/DocsMap. Used by: App.tsx.
import { StripCrumbs } from '@/components/TopStrip'
import { DocsMap } from './DocsMap'

export function DocsHome() {
  return (
    <div className="mx-auto max-w-[78rem]">
      <StripCrumbs items={[{ label: 'Dashboard', to: '/' }, { label: 'Docs' }]} />
      <DocsMap />
    </div>
  )
}
