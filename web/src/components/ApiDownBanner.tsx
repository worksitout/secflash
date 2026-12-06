// ApiDownBanner: a bar across the top while the SecFlash API can't be reached (lib/apiStatus).
// While it shows it asks /api/health every few seconds; once the API answers, the bar goes away
// and every query on screen loads again. data-top-bar makes the sidebar and the sticky bars start
// under it (--top-bars in index.css).
// Uses: lib/apiStatus, @tanstack/react-query, lucide-react, ui/button. Used by: App.
import { useQueryClient } from '@tanstack/react-query'
import { CloudOff } from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { Button } from '@/components/ui/button'
import { reportApiOk, useApiDown } from '@/lib/apiStatus'

/** How often the banner asks whether the API is back. */
export const HEALTH_POLL_MS = 5_000

export function ApiDownBanner() {
  const down = useApiDown()
  const qc = useQueryClient()
  const [checking, setChecking] = useState(false)

  const check = useCallback(async () => {
    setChecking(true)
    try {
      const res = await fetch('/api/health', { credentials: 'same-origin' })
      if (res.ok) {
        reportApiOk()
        void qc.invalidateQueries()
      }
    } catch {
      // Still down: the next poll tries again.
    } finally {
      setChecking(false)
    }
  }, [qc])

  useEffect(() => {
    if (!down) return
    const t = window.setInterval(() => void check(), HEALTH_POLL_MS)
    return () => window.clearInterval(t)
  }, [down, check])

  return (
    <div role="status" aria-live="polite" className="contents">
      {down && (
        <div
          data-top-bar
          className="fixed inset-x-0 top-0 z-40 flex min-h-(--top-bar) items-center gap-3 border-b border-line bg-raised px-10 py-1 text-sm"
        >
          <CloudOff className="size-4 shrink-0 text-muted" aria-hidden />
          <span className="min-w-0 flex-1">
            Can&apos;t reach the SecFlash server. What&apos;s on screen may be out of date; this
            bar goes away by itself when the server is back.
          </span>
          <Button variant="secondary" size="sm" disabled={checking} onClick={() => void check()}>
            {checking ? 'Checking...' : 'Try now'}
          </Button>
        </div>
      )}
    </div>
  )
}
