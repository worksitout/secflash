// useScrollSpy: watch a list of heading ids and return the one currently nearest the top of the
// viewport, so the "On this page" TOC can highlight where the reader is. Resets when the id list
// changes (e.g. switching doc pages).
// Uses: react, IntersectionObserver. Used by: DocsReader, App settings (settingsLayout).
import { useEffect, useState } from 'react'

export function useScrollSpy(ids: string[], topOffset = 96): string | null {
  const [active, setActive] = useState<string | null>(ids[0] ?? null)
  const key = ids.join('|')

  useEffect(() => {
    setActive(ids[0] ?? null)
    if (ids.length === 0 || typeof IntersectionObserver === 'undefined') return

    const seen = new Map<string, boolean>()
    const observer = new IntersectionObserver(
      (entries) => {
        for (const e of entries) seen.set(e.target.id, e.isIntersecting)
        // The topmost heading that is on screen wins; if none is, keep the last one.
        const onScreen = ids.find((id) => seen.get(id))
        if (onScreen) setActive(onScreen)
      },
      { rootMargin: `-${topOffset}px 0px -60% 0px`, threshold: 0 },
    )

    const nodes = ids
      .map((id) => document.getElementById(id))
      .filter((n): n is HTMLElement => n !== null)
    nodes.forEach((n) => observer.observe(n))
    return () => observer.disconnect()
    // key stands in for the ids array identity.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, topOffset])

  return active
}
