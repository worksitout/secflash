// DesktopGate: below 1024px wide it shows one "Desktop only" screen and nothing else (no phone layout).
// Uses: matchMedia, lucide-react. Used by: src/App.tsx (wraps every route).
import { Monitor } from 'lucide-react'
import { useSyncExternalStore, type ReactNode } from 'react'

export const MIN_WIDTH = 1024
// Printing (a report's Save as PDF) is narrower than a desktop screen but must never be gated.
const QUERY = `print, (min-width: ${MIN_WIDTH}px)`

function subscribe(cb: () => void) {
  const mq = window.matchMedia(QUERY)
  mq.addEventListener('change', cb)
  return () => mq.removeEventListener('change', cb)
}

export function useIsDesktop() {
  return useSyncExternalStore(
    subscribe,
    () => window.matchMedia(QUERY).matches,
    () => true,
  )
}

export function DesktopGate({ children }: { children: ReactNode }) {
  const desktop = useIsDesktop()
  if (desktop) return children
  return (
    <div className="flex min-h-full flex-col items-start justify-center gap-4 bg-page px-8 py-10">
      <Monitor className="size-8 text-muted" aria-hidden />
      <h1 className="text-3xl">Desktop only</h1>
      <p className="max-w-sm text-muted">
        SecFlash is laid out for screens 1024px wide or more. Open it on a laptop or desktop.
      </p>
    </div>
  )
}
