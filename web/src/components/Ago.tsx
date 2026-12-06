// Ago: a relative time ("2 hours ago") as a <time> element whose hover title is the exact local
// date and time, so "2 h ago" can always be pinned down. "never" when there is no time.
// Uses: lib/utils (ago, dateTime). Used by: list rows (scans, issues, alerts, logs, events) and the
// app and detail pages.
import { ago, dateTime } from '@/lib/utils'

export function Ago({
  iso,
  prefix = '',
  className,
}: {
  iso: string | null | undefined
  /** Words before the time, inside the same element: "Scanned " gives "Scanned 2 hours ago". */
  prefix?: string
  className?: string
}) {
  if (!iso) return <span className={className}>{prefix}never</span>
  return (
    <time dateTime={iso} title={dateTime(iso)} className={className}>
      {prefix}
      {ago(iso)}
    </time>
  )
}
