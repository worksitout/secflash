// The width of an element, kept up to date as it changes (a panel opening beside it, the window,
// the sidebar), so a drawing can be laid out at the size it is shown and its text stays at its
// real size. Give the returned ref to the element (it may mount later). 0 until measured, and
// where ResizeObserver is missing, as in tests.
// Uses: react. Used by: visuals (PathGroup, CodeByFolder).
import { useCallback, useEffect, useState } from 'react'

export function useWidth<T extends HTMLElement>() {
  const [el, setEl] = useState<T | null>(null)
  const [width, setWidth] = useState(0)
  const ref = useCallback((node: T | null) => setEl(node), [])
  useEffect(() => {
    if (!el || typeof ResizeObserver === 'undefined') return
    const read = () => setWidth(Math.round(el.clientWidth))
    read()
    const watch = new ResizeObserver(read)
    watch.observe(el)
    return () => watch.disconnect()
  }, [el])
  return [ref, width] as const
}
