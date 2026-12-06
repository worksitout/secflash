// After an update the page files get new names, so a tab opened before it asks for files that are
// gone ("Failed to fetch dynamically imported module"). This reloads the tab once to pick up the
// new build; a second failure within a minute is left alone, so a real fault can't loop.
// Uses: sessionStorage. Used by: main.tsx, components/RouteError.
const KEY = 'secflash-reloaded-at'
const WAIT_MS = 60_000

/** Whether to reload now: not when this tab already reloaded for this within the last minute. */
export function shouldReload(now: number, last: string | null): boolean {
  const at = Number(last)
  return !last || !Number.isFinite(at) || now - at > WAIT_MS
}

/** Whether an error message is a page file that is gone or could not be fetched. */
export function isStaleBuildError(message: string): boolean {
  return /dynamically imported module|Importing a module script failed|module script|Unable to preload/i.test(
    message,
  )
}

/** Reload the tab unless it already reloaded for this within the last minute. True if reloading. */
export function reloadOnce(): boolean {
  let last: string | null
  try {
    last = sessionStorage.getItem(KEY)
  } catch {
    return false // no storage to remember the reload in: don't risk a loop
  }
  if (!shouldReload(Date.now(), last)) return false
  try {
    sessionStorage.setItem(KEY, String(Date.now()))
  } catch {
    return false
  }
  window.location.reload()
  return true
}

export function reloadOnStaleBuild(): void {
  window.addEventListener('vite:preloadError', (event) => {
    if (reloadOnce()) event.preventDefault()
  })
}
