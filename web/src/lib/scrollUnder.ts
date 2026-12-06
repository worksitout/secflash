// Scrolls the window so an element's top sits just under a sticky bar (the report's compact group
// tabs, the Security page's jump list): the bar's own height is taken off, smooth unless the
// visitor asked for reduced motion.
// Uses: window.scrollTo, matchMedia. Used by: pages/reports/ReportPage, pages/app/SecurityPage.

/** True when the visitor asked the system for less motion. */
export function prefersReducedMotion(): boolean {
  return (
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  )
}

/** Scroll so `el` starts right under `bar` (or at the top without one). `overlap` pixels of the
 * element's top padding may slide under the bar, so the bar stays stuck instead of letting go
 * exactly at its edge. */
export function scrollUnder(el: HTMLElement, bar: HTMLElement | null, overlap = 2): void {
  // A bar across the top of the page (the demo notice) sits above the sticky bar.
  const topBar = document.querySelector('[data-top-bar]')?.getBoundingClientRect().height ?? 0
  const barHeight = (bar?.getBoundingClientRect().height ?? 0) + topBar
  const top = el.getBoundingClientRect().top + window.scrollY - barHeight + overlap
  window.scrollTo({ top: Math.max(0, top), behavior: prefersReducedMotion() ? 'auto' : 'smooth' })
}
