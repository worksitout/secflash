// SuspendedPage: the one screen a suspended SecFlash shows, in place of everything else. It asks
// the API every half minute whether that still holds and brings the app back when it doesn't.
// Uses: lib/suspended, lib/queryClient, lucide-react. Used by: App.
import { CirclePause } from 'lucide-react'
import { useEffect } from 'react'
import { queryClient } from '@/lib/queryClient'
import { reportSuspended, SUSPENDED_HEADER } from '@/lib/suspended'

/** How often the page asks whether the install was resumed. */
export const RESUME_POLL_MS = 30_000

async function stillSuspended(): Promise<boolean> {
  try {
    const res = await fetch('/api/auth/setup', { credentials: 'same-origin' })
    return res.headers.has(SUSPENDED_HEADER) || !res.ok
  } catch {
    return true // no answer: the next poll asks again
  }
}

export function SuspendedPage() {
  useEffect(() => {
    const t = window.setInterval(() => {
      void stillSuspended().then((still) => {
        if (still) return
        reportSuspended(false)
        void queryClient.invalidateQueries()
      })
    }, RESUME_POLL_MS)
    return () => window.clearInterval(t)
  }, [])

  return (
    <div className="flex min-h-full flex-col items-start justify-center gap-4 bg-page px-8 py-10">
      <CirclePause className="size-8 text-muted" aria-hidden />
      <h1 className="text-3xl">This SecFlash is suspended</h1>
      <p className="max-w-sm text-muted">
        Nothing is checked, watched or sent until it is resumed. Nobody can log in until then.
      </p>
    </div>
  )
}
