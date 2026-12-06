// Careful counterpart of html_vulnerable_component.tsx: the component puts its prop in as text,
// so what its callers hand it is never HTML.
import { useEffect, useRef } from 'react'

export const PlainText = ({ text }: { text: string }) => {
  const ref = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    if (ref.current) {
      ref.current.textContent = text
    }
  }, [text])
  return <div ref={ref} />
}

export const Notice = () => (
  <aside>
    <PlainText text={decodeURIComponent(window.location.search)} />
  </aside>
)
