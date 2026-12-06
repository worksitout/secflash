// Small helpers: cn() joins class names (clsx + tailwind-merge); ago() formats ages; dateTime() and
// dateOnly() are the one date format of the detail pages (the components/Ago hover uses dateTime);
// errorText(); knownApp() checks an app filter from the URL.
// Uses: clsx, tailwind-merge, date-fns. Used by: every component.
import { clsx, type ClassValue } from 'clsx'
import { formatDistanceToNowStrict } from 'date-fns'
import { twMerge } from 'tailwind-merge'

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

/** "3 hours ago" for an ISO date, or "never" when there is none. */
export function ago(iso: string | null | undefined): string {
  if (!iso) return 'never'
  return formatDistanceToNowStrict(new Date(iso), { addSuffix: true })
}

/** The exact local date and time, the same everywhere: "17 Oct 2026, 14:05". "" when none. */
export function dateTime(iso: string | null | undefined): string {
  if (!iso) return ''
  return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

/** The local date only, same style as dateTime(): "17 Oct 2026". "" when none. */
export function dateOnly(iso: string | null | undefined): string {
  if (!iso) return ''
  return new Date(iso).toLocaleDateString(undefined, { dateStyle: 'medium' })
}

/** An app filter from the URL, dropped once the apps have loaded and it isn't one of them, so a
 * stale link can't empty a list behind a dropdown that says "All apps". */
export function knownApp(id: string, apps?: { id: number }[]): string {
  return !apps || apps.some((a) => String(a.id) === id) ? id : ''
}

/** The message inside an API error body ({detail: string | [{msg}]}). */
export function errorText(err: unknown, fallback = 'Something went wrong'): string {
  const detail = (err as { detail?: unknown } | undefined)?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    const msg = (detail[0] as { msg?: string } | undefined)?.msg
    if (msg) return msg
  }
  return fallback
}

/** "42 s" or "3 min 5 s" between two ISO times; empty when it has not started. */
export function duration(start: string | null | undefined, end: string | null | undefined): string {
  if (!start) return ''
  const secs = Math.max(
    0,
    Math.round(((end ? new Date(end) : new Date()).getTime() - new Date(start).getTime()) / 1000),
  )
  return secs < 60 ? `${secs} s` : `${Math.floor(secs / 60)} min ${secs % 60} s`
}
