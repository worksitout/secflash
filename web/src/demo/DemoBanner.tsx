// DemoBanner: the bar across the top of the demo saying the data is made up, with a way to the site.
// data-top-bar makes the sidebar and the sticky bars start under it (--top-bars in index.css).
// Uses: lucide-react. Used by: App (demo build only).
import { ArrowRight, FlaskConical } from 'lucide-react'

export function DemoBanner() {
  return (
    <div
      data-top-bar
      className="fixed inset-x-0 top-0 z-40 flex min-h-(--top-bar) items-center gap-3 border-b border-line bg-raised px-10 py-1 text-sm"
    >
      <FlaskConical className="size-4 shrink-0 text-muted" aria-hidden />
      <span className="min-w-0 flex-1">
        This is a demo with made-up data. Nothing you do is saved.
      </span>
      <a href="/" className="inline-flex items-center gap-1.5 font-medium">
        Get SecFlash
        <ArrowRight className="size-4" aria-hidden />
      </a>
    </div>
  )
}
