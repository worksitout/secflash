// Sample for own-js-xss-dom and own-js-html-prop: the app's own component puts its `markup` prop
// into the page as HTML, so every caller's value is HTML. The callers are in
// html_vulnerable_footer.tsx.
import { useEffect, useRef } from 'react'

export const RawMarkup = ({ markup, tag }: { markup: string, tag?: string }) => {
  const ref = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    if (ref.current) {
      ref.current.appendChild(document.createRange().createContextualFragment(markup))
    }
  }, [markup])
  return <div data-tag={tag} ref={ref} />
}
