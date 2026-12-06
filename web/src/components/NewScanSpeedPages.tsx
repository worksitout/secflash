// SpeedPagePicker: the page list in the New scan pop-up's Speed section. The app's saved pages and
// the pages found on the site (GET /api/apps/:id/speed/pages), each with a checkbox, all ticked at
// first except legal pages (privacy, terms, cookies, imprint), which stay in the list unticked. At
// most 20 are offered; a note says when more were found. The ticked pages go in the scan's options.
// Uses: api/types (SpeedPages), lucide-react. Used by: NewScanDialog (inside NewScanOptions' SpeedOpts).
import { Loader2 } from 'lucide-react'
import type { SpeedPages } from '@/api/types'

/** PageSpeed runs per page and device (the worker takes the median of 3). */
export const RUNS_PER_PAGE = 3
/** How many PageSpeed runs the worker makes at once (worker/jobs/speed_runner.py CONCURRENCY). */
export const PARALLEL_RUNS = 10

const SOURCE_LABEL: Record<string, string> = {
  saved: 'saved',
  home: 'home page',
  sitemap: 'sitemap',
  links: 'linked',
}

/** The pages ticked before the person changes anything: all but the legal ones, in list order. */
export function defaultTicked(data: SpeedPages | undefined): string[] {
  return (data?.pages ?? []).filter((p) => !p.legal).map((p) => p.url)
}

/** The path of a page on this app ("/" for the home page). */
function pathOf(appUrl: string, url: string): string {
  const base = appUrl.replace(/\/+$/, '')
  const rest = url.startsWith(base) ? url.slice(base.length) : url
  return rest.startsWith('/') ? rest : `/${rest}`
}

export function SpeedPagePicker({
  appUrl,
  data,
  loading,
  failed,
  ticked,
  setTicked,
  devices,
}: {
  appUrl: string
  data: SpeedPages | undefined
  loading: boolean
  failed: boolean
  ticked: string[]
  setTicked: (urls: string[]) => void
  /** Devices measured (1 or 2), for the run count. */
  devices: number
}) {
  if (loading) {
    return (
      <p className="flex items-center gap-2 text-sm text-muted">
        <Loader2 className="size-4 animate-spin" aria-hidden />
        Looking for pages: the saved ones, the sitemap and the home page&apos;s links.
      </p>
    )
  }
  if (failed || !data) {
    return (
      <p className="text-sm text-muted">
        Couldn&apos;t look for pages. The pages saved in App settings are tested, legal pages
        skipped.
      </p>
    )
  }
  const pages = data.pages
  if (pages.length === 0) {
    return <p className="text-sm text-muted">No page is inside the scan scope.</p>
  }

  function toggle(url: string) {
    const next = ticked.includes(url) ? ticked.filter((u) => u !== url) : [...ticked, url]
    // Kept in list order, so the scan tests them in the order shown.
    setTicked(pages.map((p) => p.url).filter((u) => next.includes(u)))
  }

  const runs = ticked.length * devices * RUNS_PER_PAGE
  return (
    <div className="grid min-w-0 flex-1 gap-2">
      <ul
        aria-label="Pages to test"
        className="max-h-64 divide-y divide-line overflow-y-auto rounded-md border border-line"
      >
        {pages.map((p) => {
          const id = `speed-page-${p.url}`
          return (
            <li key={p.url} className="flex items-center gap-3 px-3 py-1.5">
              <input
                id={id}
                type="checkbox"
                className="size-4 accent-brand"
                checked={ticked.includes(p.url)}
                onChange={() => toggle(p.url)}
              />
              <label htmlFor={id} className="min-w-0 flex-1 truncate font-mono text-xs">
                {pathOf(appUrl, p.url)}
              </label>
              <span className="text-xs text-muted">
                {p.legal ? 'legal' : (SOURCE_LABEL[p.source] ?? p.source)}
              </span>
            </li>
          )
        })}
      </ul>
      <p className="text-xs text-muted">
        {ticked.length} of {pages.length} ticked, {runs} PageSpeed runs, up to {PARALLEL_RUNS} at a
        time on Google&apos;s servers.
        {pages.some((p) => p.legal) &&
          ' Legal pages (privacy, terms, cookies, imprint) start unticked.'}
      </p>
      {data.total > pages.length && (
        <p className="text-xs text-muted">
          Showing the first {pages.length} of {data.total} pages found: {data.max} is the most per
          scan. Pages saved in App settings, Pages to scan, come first.
        </p>
      )}
      {ticked.length === 0 && (
        <p role="alert" className="text-xs text-critical-text">
          Tick at least one page to test.
        </p>
      )}
    </div>
  )
}
