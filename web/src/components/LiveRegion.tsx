// LiveRegion: a screen-reader-only polite announcement, for what changes without a page load: how
// many results a filter left, a scan's progress. SkipLink: the first Tab stop on every page, which
// jumps past the sidebar to the page's main content.
// Uses: nothing. Used by: ShellLayout (SkipLink), the list pages (result counts),
// report/RunProgress and OverviewPage (report progress).

export function LiveRegion({ text }: { text: string }) {
  return (
    <p role="status" aria-live="polite" aria-atomic="true" className="sr-only">
      {text}
    </p>
  )
}

/** "1 issue" / "3 issues", with a "+" when more can be loaded. */
export function countText(n: number, noun: string, more = false, plural = `${noun}s`): string {
  return `${n}${more ? '+' : ''} ${n === 1 && !more ? noun : plural}`
}

export const MAIN_ID = 'main'

export function SkipLink() {
  return (
    <a
      href={`#${MAIN_ID}`}
      onClick={(e) => {
        // Move focus (not just the view) so the next Tab continues inside the page.
        e.preventDefault()
        const main = document.getElementById(MAIN_ID)
        main?.focus()
        main?.scrollIntoView?.({ block: 'start' })
      }}
      className="sr-only rounded-md bg-brand px-4 py-2 text-sm font-medium text-brand-ink no-underline focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50"
    >
      Skip to content
    </a>
  )
}
